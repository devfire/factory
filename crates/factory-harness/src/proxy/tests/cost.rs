use super::*;
use crate::proxy::pricing::{price_usage_micros, pricing_for};
use crate::proxy::response::extract_response_usage;

#[tokio::test]
async fn priced_tokens_become_authoritative_known_cost() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "event: message_start\n\
                 data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0,\"output_tokens\":1}}}\n\
                 \n\
                 event: message_delta\n\
                 data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":100}}\n\
                 \n",
            ))
            .mount(&upstream)
            .await;
    let config = ProviderConfig {
        provider: Provider::Anthropic,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
    };
    let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("proxy starts");
    let guard = proxy
        .mint(
            vec![Provider::Anthropic],
            Some("claude-sonnet-4-5".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let resp = reqwest::Client::new()
        .post(format!("{}/anthropic/v1/messages", proxy.base_url()))
        .header("authorization", format!("Bearer {}", guard.token()))
        .body(r#"{"model":"claude-sonnet-4-5","max_tokens":10,"messages":[]}"#)
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.text().await.expect("drain stream");
    let snap = guard.usage_snapshot();
    assert_eq!(snap.tokens.input_tokens, 1000);
    assert_eq!(snap.tokens.output_tokens, 100);
    // 1000 in @ $3/MTok + 100 out @ $15/MTok = $0.0045.
    assert_eq!(
        snap.known_cost_usd,
        CostUsd::try_from_micros(4_500).expect("cost")
    );
    assert_eq!(snap.authoritative_cost_usd(), Some(snap.known_cost_usd));
    assert_eq!(snap.reported_cost_usd, CostUsd::ZERO);
}

#[tokio::test]
async fn unpriced_model_marks_cost_non_authoritative() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "id": "r", "usage": { "input_tokens": 10, "output_tokens": 5 } }),
        ))
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
    };
    let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("proxy starts");
    let guard = proxy
        .mint(
            vec![Provider::OpenAi],
            Some("unpriced-model-9000".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let resp = reqwest::Client::new()
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", format!("Bearer {}", guard.token()))
        .body(r#"{"model":"unpriced-model-9000"}"#)
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.text().await.expect("drain");
    let snap = guard.usage_snapshot();
    assert_eq!(snap.tokens.input_tokens, 10);
    assert_eq!(snap.known_cost_usd, CostUsd::ZERO);
    assert!(!snap.cost_authoritative);
    assert_eq!(snap.authoritative_cost_usd(), None);
}

#[test]
fn usage_extraction_covers_provider_dialects() {
    // OpenRouter JSON: provider-reported cost + OpenAI token details.
    let or = extract_response_usage(
            br#"{"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150,"cost":0.0123,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens_details":{"reasoning_tokens":20}}}"#,
        );
    assert_eq!(or.tokens.input_tokens, 100);
    assert_eq!(or.tokens.output_tokens, 50);
    assert_eq!(or.tokens.cache_read_tokens, 40);
    assert_eq!(or.tokens.reasoning_tokens, 20);
    assert_eq!(or.reported_cost_micros, 12_300);

    // Anthropic SSE: input/cache from message_start, final cumulative
    // output from message_delta (max-merge, never summed).
    let anthropic = extract_response_usage(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":900,\"output_tokens\":1}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n",
        );
    assert_eq!(anthropic.tokens.input_tokens, 10);
    assert_eq!(anthropic.tokens.cache_write_tokens, 100);
    assert_eq!(anthropic.tokens.cache_read_tokens, 900);
    assert_eq!(anthropic.tokens.output_tokens, 42);

    // Google JSON: usageMetadata with thoughts apart from candidates.
    let google = extract_response_usage(
            br#"{"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":200,"cachedContentTokenCount":300,"thoughtsTokenCount":50,"totalTokenCount":1250}}"#,
        );
    assert_eq!(google.tokens.input_tokens, 1000);
    assert_eq!(google.tokens.output_tokens, 200);
    assert_eq!(google.tokens.cache_read_tokens, 300);
    assert_eq!(google.tokens.reasoning_tokens, 50);

    assert!(!extract_response_usage(b"no usage here").has_usage);
}

#[test]
fn reconcile_never_lets_omp_undercut_proxy() {
    let snap = |known_micros: i64, authoritative: bool| GrantUsageSnapshot {
        requests: 1,
        in_flight: 0,
        reported_cost_usd: CostUsd::ZERO,
        known_cost_usd: CostUsd::try_from_micros(known_micros).expect("cost"),
        tokens: TokenUsage::default(),
        cost_authoritative: authoritative,
    };
    let omp_low = Some(CostUsd::try_from_micros(100_000).expect("cost"));
    let omp_high = Some(CostUsd::try_from_micros(900_000).expect("cost"));
    // Proxy knows $0.50: a spoofed-low omp report ($0.10) cannot lower it.
    assert_eq!(
        reconcile_task_cost(&snap(500_000, true), omp_low),
        Some(CostUsd::try_from_micros(500_000).expect("cost"))
    );
    // A higher omp report may only raise the recorded cost.
    assert_eq!(
        reconcile_task_cost(&snap(500_000, true), omp_high),
        omp_high
    );
    // Proxy knows nothing (unpriced model): omp fallback, documented gap.
    assert_eq!(reconcile_task_cost(&snap(0, false), omp_low), omp_low);
    assert_eq!(reconcile_task_cost(&snap(0, false), None), None);
}

#[test]
fn pricing_respects_provider_cache_accounting() {
    let pricing = pricing_for("anthropic/claude-sonnet-4.5").expect("priced");
    // Anthropic: 10 uncached in, 100 cache-write @1.25x, 900 cache-read
    // @0.1x, 42 out -> 30 + 375 + 270 + 630 = 1305 micro-USD.
    let anthropic_usage = TokenUsage {
        input_tokens: 10,
        output_tokens: 42,
        cache_read_tokens: 900,
        cache_write_tokens: 100,
        reasoning_tokens: 0,
    };
    assert_eq!(
        price_usage_micros(Provider::Anthropic, pricing, &anthropic_usage),
        1_305
    );
    // OpenAI: cached tokens are a subset of input (60 uncached + 40
    // cached), reasoning already inside output.
    let openai_pricing = pricing_for("gpt-5.2").expect("priced");
    let openai_usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 50,
        cache_read_tokens: 40,
        cache_write_tokens: 0,
        reasoning_tokens: 20,
    };
    assert_eq!(
        price_usage_micros(Provider::OpenAi, openai_pricing, &openai_usage),
        105 + 7 + 700
    );
    // Google: thoughts bill as output on top of candidates.
    let google_pricing = pricing_for("models/gemini-2.5-flash").expect("priced");
    let google_usage = TokenUsage {
        input_tokens: 1000,
        output_tokens: 200,
        cache_read_tokens: 300,
        cache_write_tokens: 0,
        reasoning_tokens: 50,
    };
    assert_eq!(
        price_usage_micros(Provider::Google, google_pricing, &google_usage),
        210 + 9 + 625
    );
    assert!(pricing_for("some/unpriced-model-9000").is_none());
}

#[test]
fn models_yml_points_providers_at_proxy_with_token_only() {
    let yml = render_models_yml(
        "http://127.0.0.1:4321",
        "factory-proxy.tok",
        &[Provider::Anthropic, Provider::Google],
    );
    assert!(yml.contains("baseUrl: http://127.0.0.1:4321/anthropic"));
    assert!(yml.contains("baseUrl: http://127.0.0.1:4321/google/v1beta"));
    assert!(yml.contains("apiKey: factory-proxy.tok"));
    assert!(!yml.contains(REAL_KEY));
}
