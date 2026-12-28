use super::*;
use crate::proxy::response::{extract_response_usage, price_usage_micros, pricing_for};

#[tokio::test]
async fn priced_tokens_become_authoritative_known_cost() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "event: message_start\n\
                 data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":300,\"cache_creation\":{\"ephemeral_5m_input_tokens\":100,\"ephemeral_1h_input_tokens\":200},\"output_tokens\":1}}}\n\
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
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("claude-sonnet-4-5".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/anthropic/v1/messages",
        r#"{"model":"claude-sonnet-4-5","max_tokens":10,"messages":[]}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    assert_eq!(snap.tokens.input_tokens, 1000);
    assert_eq!(snap.tokens.output_tokens, 100);
    assert_eq!(snap.tokens.cache_write_tokens, 300);
    // 4500 micros for input/output, plus 100 short writes at $3.75/MTok
    // and 200 one-hour writes at $6/MTok, with no double counting.
    assert_eq!(
        snap.known_cost_usd,
        CostUsd::try_from_micros(6_075).expect("cost")
    );
    assert_eq!(snap.authoritative_cost_usd(), Some(snap.known_cost_usd));
    assert_eq!(snap.reported_cost_usd, CostUsd::ZERO);
}

#[tokio::test]
async fn openai_ignores_reported_cost_and_charges_for_tokens() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usage": { "input_tokens": 1000, "output_tokens": 100, "cost": 0.000001 }
        })))
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    assert_eq!(snap.reported_cost_usd, CostUsd::ZERO);
    assert_eq!(snap.known_cost_usd.as_micros(), 3_150);
    assert!(snap.cost_authoritative);
}

#[tokio::test]
async fn unknown_usage_or_price_consumes_budget_until_refused() {
    let cases = [
        (
            "chat stream without usage",
            Provider::OpenAi,
            "/v1/chat/completions",
            "gpt-5.2",
            serde_json::json!({ "stream": true, "stream_options": { "include_usage": false } }),
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n",
            // Unlimited generation uses the estimate ceiling at $14/MTok.
            1_792_000,
        ),
        (
            "stream dropped after message_start",
            Provider::Anthropic,
            "/v1/messages",
            "claude-sonnet-4-5",
            serde_json::json!({ "stream": true, "max_tokens": 1000 }),
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n\
             data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hello\"}}\n\n",
            // At least the requested 1000 output tokens at $15/MTok.
            15_000,
        ),
        (
            "fragment with an embedded price",
            Provider::OpenRouter,
            "/api/v1/chat/completions",
            "gpt-5.2",
            serde_json::json!({ "max_tokens": 1000 }),
            r#"truncated {"usage":{"prompt_tokens":1,"cost":0.000001}}"#,
            14_000,
        ),
        (
            "missing candidate counter",
            Provider::Google,
            "/v1beta/models/gemini-2.5-flash:generateContent",
            "gemini-2.5-flash",
            serde_json::json!({ "generationConfig": { "maxOutputTokens": 1000 } }),
            r#"{"usageMetadata":{"promptTokenCount":10,"totalTokenCount":10}}"#,
            2_500,
        ),
        (
            "unpriced model",
            Provider::OpenAi,
            "/v1/responses",
            "unpriced-model-9000",
            serde_json::json!({}),
            "{\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}",
            // Fallback rate: 10 in @ $15/MTok + 5 out @ $75/MTok.
            525,
        ),
    ];
    for (case, provider, route, model, mut request, response, min_micros) in cases {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_string(response))
            .expect(1)
            .mount(&upstream)
            .await;
        let config = ProviderConfig {
            provider,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
            bedrock: None,
        };
        let proxy = CredentialProxy::new().expect("proxy created");
        let mut guard = proxy
            .mint(
                vec![config],
                Some(model.to_owned()),
                CostUsd::try_from_micros(1).expect("cost"),
                Vec::new(),
                GrantLimits::default(),
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint");
        let socket = serve_task_socket(&mut guard);
        request["model"] = model.into();
        let request = request.to_string();
        let target = format!("/{}{route}", provider.segment());

        let (first, _) = socket_request(socket.path(), "POST", &target, &request, &[]).await;
        assert_eq!(first, StatusCode::OK, "{case}");
        let snap = guard.usage_snapshot();
        assert!(!snap.cost_authoritative, "{case}");
        assert!(
            snap.known_cost_usd.as_micros() >= min_micros,
            "{case}: {snap:?}"
        );
        let (second, _) = socket_request(socket.path(), "POST", &target, &request, &[]).await;
        assert_eq!(second, StatusCode::FORBIDDEN, "{case}");

        if provider == Provider::OpenAi && route == "/v1/chat/completions" {
            let sent = upstream.received_requests().await.expect("recorded");
            let sent: serde_json::Value = sent[0].body_json().expect("json body");
            assert_eq!(sent["stream_options"]["include_usage"], true);
        }
    }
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
    assert_eq!(or.reported_cost_micros, Some(12_300));

    let byok = extract_response_usage(
        br#"{"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.002,"is_byok":true,"cost_details":{"upstream_inference_cost":0.01}}}"#,
    );
    assert_eq!(byok.reported_cost_micros, Some(12_000));
    let missing =
        extract_response_usage(br#"{"usage":{"cost":0.002,"is_byok":true,"prompt_tokens":10}}"#);
    assert_eq!(missing.reported_cost_micros, None);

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
    let partial = extract_response_usage(
        br#"{"usageMetadata":{"promptTokenCount":10,"totalTokenCount":10}}"#,
    );
    assert_eq!(partial.tokens.input_tokens, 10);
}

#[test]
fn fragment_usage_never_trusts_provider_cost() {
    let usage = extract_response_usage(
        br#"prefix "usage": {"input_tokens": 10, "output_tokens": 5, "cost": 99.0}"#,
    );
    assert_eq!(usage.tokens.input_tokens, 10);
    assert_eq!(usage.reported_cost_micros, None);
    assert!(usage.has_usage);
}

#[test]
fn usage_extraction_covers_openai_responses_completed() {
    // OpenAI Responses API: final usage lives under `response.usage` in
    // the `response.completed` SSE event (not top-level `usage`).
    let completed = extract_response_usage(
        b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":120,\"output_tokens\":30,\"input_tokens_details\":{\"cached_tokens\":90},\"output_tokens_details\":{\"reasoning_tokens\":10}}}}\n\n",
    );
    assert_eq!(completed.tokens.input_tokens, 120);
    assert_eq!(completed.tokens.output_tokens, 30);
    assert_eq!(completed.tokens.cache_read_tokens, 90);
    assert_eq!(completed.tokens.reasoning_tokens, 10);
}

#[test]
fn pricing_tolerates_dated_snapshot_suffixes() {
    // Dated pins price like their base model; non-date suffixes are kept.
    assert!(pricing_for("claude-sonnet-4-5-20250929").is_some());
    assert!(pricing_for("gpt-4o-2024-05-13").is_some());
    assert!(pricing_for("gpt-4o-mini").is_some());
    assert!(pricing_for("gpt-4o-2024").is_none());
}

#[test]
fn reconcile_never_lets_omp_undercut_proxy() {
    let snap = |known_micros: i64, authoritative: bool| GrantUsageSnapshot {
        requests: 1,
        in_flight: 0,
        reported_cost_usd: CostUsd::ZERO,
        known_cost_usd: CostUsd::try_from_micros(known_micros).expect("cost"),
        known_cost_by_provider: [CostUsd::ZERO; 5],
        tokens: TokenUsage::default(),
        cost_authoritative: authoritative,
        mcp_requests: 0,
        mcp_auth_failures: 0,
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
    // Nothing billable went through the proxy: only omp's report exists.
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
    for (model, expected) in [("claude-sonnet-4-6", 1_305), ("claude-opus-4-6", 2_175)] {
        let rates = pricing_for(model).expect("standard model rates");
        assert_eq!(
            price_usage_micros(Provider::Anthropic, rates, &anthropic_usage),
            expected
        );
    }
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
fn operator_pricing_overrides_unknown_models() {
    use crate::proxy::response::pricing_with_overrides;
    let raw = r#"{"custom-model":{"input":1000000,"output":2000000}}"#;
    let pricing =
        pricing_with_overrides("custom-model-2026-01-01", Some(raw)).expect("operator pricing");
    let tokens = TokenUsage {
        input_tokens: 10,
        output_tokens: 20,
        cache_read_tokens: 1,
        cache_write_tokens: 5,
        reasoning_tokens: 0,
    };
    assert_eq!(
        price_usage_micros(Provider::Anthropic, pricing, &tokens),
        56
    );
    assert!(pricing_with_overrides("custom-model", Some("{}")).is_none());
    assert!(pricing_with_overrides("gpt-5.2", Some("invalid")).is_some());
}

#[test]
fn usage_extraction_salvages_usage_from_truncated_line_tail() {
    // Head of an over-long `response.completed` line was dropped; the
    // tail fragment still carries the final usage object.
    let tail = "xxxx\"}},\"usage\":{\"input_tokens\":120,\"output_tokens\":30}}}}".to_string();
    let usage = extract_response_usage(tail.as_bytes());
    assert_eq!(usage.tokens.input_tokens, 120);
    assert_eq!(usage.tokens.output_tokens, 30);
}

#[test]
fn usage_extraction_ignores_null_empty_escaped_and_unrelated_usage() {
    // Intermediate streaming chunks carry `"usage": null` or `{}` and must
    // never count as `has_usage` (otherwise a truncated/dropped stream
    // would record an authoritative $0).
    assert!(!extract_response_usage(br#"{"choices":[],"usage":null}"#).has_usage);
    assert!(
        !extract_response_usage(
            br#"{"type":"response.created","response":{"id":"r1","usage":null}}"#
        )
        .has_usage
    );
    assert!(!extract_response_usage(br#"{"usage":{}}"#).has_usage);

    // Fragment scanning skips escaped `"usage"` strings, prose colons, and
    // unrelated objects before finding the real trailing usage object.
    let noisy_fragment = br#"xxxx \"usage\": {\"input_tokens\": 999999} "usage" note: {"input_tokens": 888888}, "usage": {"limit": "10/min"}, "usage": null, "usage" : {"input_tokens": 120, "output_tokens": 30}}}"#;
    let usage = extract_response_usage(noisy_fragment);
    assert!(usage.has_usage);
    assert_eq!(usage.tokens.input_tokens, 120);
    assert_eq!(usage.tokens.output_tokens, 30);
}

#[tokio::test]
async fn oversized_sse_line_marks_cost_unknown_and_salvages_usage_floor() {
    let upstream = MockServer::start().await;
    let filler = "x".repeat(2 * 1024 * 1024);
    let body_head_usage = format!(
        "event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"usage\":{{\"input_tokens\":1000,\"output_tokens\":100}},\"output_text\":\"{filler}\"}}}}\n\n"
    );
    let body_tail_usage = format!(
        "event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"output_text\":\"{filler}\",\"usage\":{{\"input_tokens\":2000,\"output_tokens\":200}}}}}}\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(body_head_usage),
        )
        .up_to_n_times(1)
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(body_tail_usage),
        )
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            // Two 2 MiB replies at $14/MTok, estimated at three bytes per token.
            CostUsd::from_usd_whole(25),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2"}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    // Truncated line marks cost non-authoritative, while sliding-window
    // salvage still recovers the usage floor (never silently dropping to $0).
    assert!(!snap.cost_authoritative);
    assert_eq!(snap.tokens.input_tokens, 1000);
    assert_eq!(snap.tokens.output_tokens, 100);
    let floor = i64::from((2_u32 * 1024 * 1024).div_ceil(3)) * 14;
    assert!(snap.known_cost_usd.as_micros() >= floor);

    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2"}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    assert!(!snap.cost_authoritative);
    assert_eq!(snap.tokens.input_tokens, 3000);
    assert_eq!(snap.tokens.output_tokens, 300);
    assert!(snap.known_cost_usd.as_micros() >= 2 * floor);
}

#[tokio::test]
async fn oversized_sse_line_salvages_usage_straddling_line_cap_boundary() {
    let upstream = MockServer::start().await;
    // Place `"usage":{...}` directly across the 256 KiB line cap so a
    // naive buffer clear would cut the object in half; the overlap window
    // must keep it intact while still flagging non-authoritative cost.
    let prefix = "data: {\"type\":\"response.completed\",\"response\":{\"output_text\":\"";
    let pad_len = (256 * 1024usize).saturating_sub(prefix.len() + 20);
    let pad = "a".repeat(pad_len);
    let tail_pad = "b".repeat(512 * 1024);
    let body = format!(
        "{prefix}{pad}\",\"usage\":{{\"input_tokens\":777,\"output_tokens\":33}},\"extra\":\"{tail_pad}\"}}}}\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(body),
        )
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2"}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    assert!(!snap.cost_authoritative);
    assert_eq!(snap.tokens.input_tokens, 777);
    assert_eq!(snap.tokens.output_tokens, 33);
    assert!(snap.known_cost_usd > CostUsd::ZERO);
}

#[tokio::test]
async fn null_usage_streaming_chunks_are_charged_an_estimate_not_authoritative_zero() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(
                    "event: response.created\n\
                     data: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\",\"usage\":null}}\n\
                     \n\
                     data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\
                     \n\
                     data: [DONE]\n\n",
                ),
        )
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2"}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    assert!(snap.known_cost_usd > CostUsd::ZERO);
    assert!(!snap.cost_authoritative);
}

#[tokio::test]
async fn openrouter_byok_charges_upstream_and_fee_or_falls_back_to_tokens() {
    for (details, reported, billed) in [
        (
            serde_json::json!({"upstream_inference_cost": 0.01}),
            12_000,
            12_000,
        ),
        (serde_json::json!({}), 0, 3_150),
    ] {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "usage": {"is_byok": true, "cost": 0.002, "cost_details": details,
                          "prompt_tokens": 1000, "completion_tokens": 100}
            })))
            .mount(&upstream)
            .await;
        let (_proxy, guard, socket) = start_provider_proxy(&upstream, Provider::OpenRouter);
        let (status, _) = socket_request(
            socket.path(),
            "POST",
            "/openrouter/api/v1/chat/completions",
            &chat_body("gpt-5.2"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let snap = guard.usage_snapshot();
        assert_eq!(snap.reported_cost_usd.as_micros(), reported);
        assert_eq!(snap.known_cost_usd.as_micros(), billed);
        assert!(snap.cost_authoritative);
    }
}

#[tokio::test]
async fn openrouter_models_only_request_prices_from_table_without_usage_cost() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "gen-1",
            "usage": { "prompt_tokens": 1000, "completion_tokens": 100 }
        })))
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenRouter,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openrouter/api/v1/chat/completions",
        r#"{"models":["gpt-5.2"],"messages":[]}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    // 1000 in @ $1.75/MTok + 100 out @ $14/MTok = 1750 + 1400 = 3150 micro-USD.
    assert_eq!(
        snap.known_cost_usd,
        CostUsd::try_from_micros(3_150).expect("cost")
    );
    assert!(snap.cost_authoritative);
}

#[tokio::test]
async fn discovery_and_count_tokens_routes_keep_cost_authoritative() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages/count_tokens"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "input_tokens": 42 })),
        )
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1beta/models/gemini-2.5-flash"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "name": "models/gemini-2.5-flash" })),
        )
        .mount(&upstream)
        .await;
    let proxy = CredentialProxy::new().expect("proxy created");
    let configs = vec![
        ProviderConfig {
            provider: Provider::Anthropic,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
            bedrock: None,
        },
        ProviderConfig {
            provider: Provider::Google,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
            bedrock: None,
        },
    ];
    let mut guard = proxy
        .mint(
            configs,
            None,
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/anthropic/v1/messages/count_tokens",
        r#"{"model":"claude-sonnet-4-5","messages":[]}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = socket_request(
        socket.path(),
        "GET",
        "/google/v1beta/models/gemini-2.5-flash",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    assert!(guard.usage_snapshot().cost_authoritative);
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
