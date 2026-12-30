use super::*;
use crate::proxy::response::{extract_response_usage, price_usage_micros, pricing_for};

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
    // 1000 in @ $3/MTok + 100 out @ $15/MTok = $0.0045.
    assert_eq!(
        snap.known_cost_usd,
        CostUsd::try_from_micros(4_500).expect("cost")
    );
    assert_eq!(snap.authoritative_cost_usd(), Some(snap.known_cost_usd));
    assert_eq!(snap.reported_cost_usd, CostUsd::ZERO);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unknown_usage_or_price_consumes_budget_until_refused() {
    let cases = [
        (
            "chat stream without usage",
            Provider::OpenAi,
            "/v1/chat/completions",
            "gpt-5.2",
            serde_json::json!({ "stream": true, "stream_options": { "include_usage": false } }),
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n",
            // The default 128000 output tokens @ $14/MTok.
            1_792_000,
            None,
        ),
        (
            "error-only 200 SSE stream",
            Provider::OpenAi,
            "/v1/chat/completions",
            "gpt-5.2",
            serde_json::json!({ "stream": true }),
            "data: {\"error\":{\"message\":\"overloaded\"}}\n\ndata: [DONE]\n\n",
            // Input estimate only (well below the 128k output estimate of 1,792,000 micros).
            1,
            Some(10_000),
        ),
        (
            "anthropic error-only 200 SSE stream",
            Provider::Anthropic,
            "/v1/messages",
            "claude-sonnet-4-5",
            serde_json::json!({ "stream": true, "max_tokens": 64000 }),
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
            // Input estimate only (well below the 64k output estimate of 960,000 micros).
            1,
            Some(10_000),
        ),
        (
            "stream dropped after message_start",
            Provider::Anthropic,
            "/v1/messages",
            "claude-sonnet-4-5",
            serde_json::json!({ "stream": true, "max_tokens": 1000 }),
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n\
             data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hello\"}}\n\n",
            // 10 in @ $3/MTok + over 50 estimated out @ $15/MTok.
            30 + 750,
            None,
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
            None,
        ),
    ];
    for (case, provider, route, model, mut request, response, min_micros, max_micros) in cases {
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
        if let Some(max_micros) = max_micros {
            assert!(
                snap.known_cost_usd.as_micros() < max_micros,
                "{case}: expected < {max_micros}, got {snap:?}"
            );
        }
        let (second, _) = socket_request(socket.path(), "POST", &target, &request, &[]).await;
        assert_eq!(second, StatusCode::FORBIDDEN, "{case}");

        if route == "/v1/chat/completions" {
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
            CostUsd::from_usd_whole(50),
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
    assert!(snap.known_cost_usd > CostUsd::ZERO);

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
            CostUsd::from_usd_whole(50),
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

#[tokio::test]
async fn request_cancelled_before_headers_still_charges_estimate() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{}")
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let socket_path = socket.path().to_path_buf();
    let call = tokio::spawn(async move {
        socket_request(
            &socket_path,
            "POST",
            "/openai/v1/chat/completions",
            r#"{"model":"gpt-5.2","messages":[],"max_tokens":100000}"#,
            &[],
        )
        .await
    });
    // Wait until the request reached the upstream (the estimate is
    // charged before the send), then revoke the grant mid-flight.
    for _ in 0..200 {
        if !upstream
            .received_requests()
            .await
            .expect("recorded")
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let usage = guard.revoke();
    let _result = call.await;
    let snap = usage.snapshot();
    // 100k output tokens @ $14/MTok, plus the input estimate.
    assert!(snap.known_cost_usd.as_micros() >= 1_400_000, "{snap:?}");
    assert!(!snap.cost_authoritative, "{snap:?}");
}

#[tokio::test]
async fn in_flight_estimate_does_not_refuse_parallel_request_under_budget() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{}")
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usage": { "input_tokens": 100, "output_tokens": 10 }
        })))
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
            CostUsd::from_usd_whole(1),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    let socket_path = socket.path().to_path_buf();
    let first = tokio::spawn(async move {
        socket_request(
            &socket_path,
            "POST",
            "/openai/v1/chat/completions",
            r#"{"model":"gpt-5.2","messages":[],"max_tokens":100000}"#,
            &[],
        )
        .await
    });
    // Wait until the first request (100k output tokens @ $14/MTok = $1.40
    // reserved, above the $1 budget) reaches the upstream.
    for _ in 0..200 {
        if !upstream
            .received_requests()
            .await
            .expect("recorded")
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // While the first request is still pending, a second small request must
    // be admitted (200 OK, not 403), because settled spend is still $0.
    let (second_status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2","max_output_tokens":100}"#,
        &[],
    )
    .await;
    assert_eq!(second_status, StatusCode::OK);

    // The live snapshot still includes the pending reservation on top of
    // settled spend, and revoking keeps the cancelled call's estimate.
    let mid_snap = guard.usage_snapshot();
    assert!(
        mid_snap.known_cost_usd.as_micros() >= 1_400_000,
        "{mid_snap:?}"
    );
    assert!(!mid_snap.cost_authoritative, "{mid_snap:?}");

    let usage = guard.revoke();
    let _result = first.await;
    let final_snap = usage.snapshot();
    assert!(
        final_snap.known_cost_usd.as_micros() >= 1_400_000,
        "{final_snap:?}"
    );
    assert!(!final_snap.cost_authoritative, "{final_snap:?}");
}

#[test]
fn pricing_covers_documented_and_current_direct_provider_models() {
    let models = [
        // Documented / example models and current Claude 4.6 / 4.5 / 4.x.
        "anthropic/claude-sonnet-4-6",
        "anthropic/claude-opus-4-6",
        "anthropic/claude-sonnet-4-5",
        "anthropic/claude-opus-4-5",
        "anthropic/claude-haiku-4-5",
        "anthropic/claude-sonnet-4",
        "anthropic/claude-opus-4-1",
        // Current OpenAI models.
        "openai/gpt-5.4",
        "openai/gpt-5.4-mini",
        "openai/gpt-5.4-nano",
        "openai/gpt-5.3-codex",
        "openai/gpt-5.2",
        "openai/gpt-5.1",
        "openai/gpt-5",
        "openai/gpt-5-mini",
        "openai/gpt-5-nano",
        "openai/gpt-4.1",
        "openai/gpt-4o",
        "openai/gpt-4o-mini",
        "openai/o3",
        "openai/o4-mini",
        // Current Google Gemini models.
        "google/gemini-3.1-pro-preview",
        "google/gemini-3-flash-preview",
        "google/gemini-2.5-pro",
        "google/gemini-2.5-flash",
        "google/gemini-2.5-flash-lite",
        "google/gemini-2.0-flash",
        // Bedrock models (with and without cross-region geo prefix / version).
        "bedrock/us.anthropic.claude-sonnet-4-6-v1:0",
        "bedrock/us.anthropic.claude-opus-4-6-v1:0",
        "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0",
        "bedrock/amazon.nova-pro-v1:0",
        "bedrock/amazon.nova-lite-v1:0",
        "bedrock/amazon.nova-micro-v1:0",
        "bedrock/amazon.nova-2-pro-v1:0",
        "bedrock/amazon.nova-2-lite-v1:0",
        "bedrock/deepseek.r1-v1:0",
    ];
    for model in models {
        assert!(
            pricing_for(model).is_some(),
            "expected built-in pricing for {model}"
        );
    }
}

#[test]
fn pricing_table_operator_overrides_validate_and_take_precedence() {
    use crate::proxy::pricing::PricingTable;

    let table = PricingTable::from_json(
        r#"{
            "custom-model-v1": {"input": 2.0, "output": 8.0, "cache_read": 0.2, "cache_write": 2.5, "cache_write_1h": 4.0},
            "anthropic/claude-sonnet-4-6": {"input": 1.0, "output": 5.0}
        }"#,
    )
    .expect("valid override JSON");

    let custom = table.pricing_for("custom-model-v1").expect("custom priced");
    assert_eq!(custom.input, 2_000_000);
    assert_eq!(custom.output, 8_000_000);
    assert_eq!(custom.cache_read, 200_000);
    assert_eq!(custom.cache_write, 2_500_000);
    assert_eq!(custom.cache_write_1h, 4_000_000);

    // Override takes precedence over built-in pricing.
    let overridden = table
        .pricing_for("claude-sonnet-4-6")
        .expect("overridden priced");
    assert_eq!(overridden.input, 1_000_000);
    assert_eq!(overridden.output, 5_000_000);
    assert_eq!(overridden.cache_write_1h, 2_000_000);

    // Built-in entries remain available for non-overridden models.
    assert!(table.pricing_for("gpt-5.2").is_some());

    // Invalid overrides fail closed.
    assert!(PricingTable::from_json(r#"{"m":{"input":-1.0,"output":1.0}}"#).is_err());
    assert!(PricingTable::from_json(r#"{"m":{"input":1.0,"output":1.0,"unknown":2.0}}"#).is_err());
    assert!(PricingTable::from_json(r#"{"":{"input":1.0,"output":1.0}}"#).is_err());
}

#[tokio::test]
async fn operator_pricing_override_prices_custom_model_authoritatively() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usage": { "input_tokens": 1_000_000, "output_tokens": 1_000_000 }
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy =
        CredentialProxy::with_pricing_json(r#"{"brand-new-model": {"input": 2.0, "output": 6.0}}"#)
            .expect("proxy with custom pricing");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("brand-new-model".to_owned()),
            CostUsd::from_usd_whole(20),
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
        "/openai/v1/responses",
        r#"{"model":"brand-new-model"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    // $2 + $6 = $8 (not $15 + $75 = $90 fallback).
    assert_eq!(snap.known_cost_usd, CostUsd::from_usd_whole(8));
    assert!(snap.cost_authoritative);
}

#[tokio::test]
async fn anthropic_one_hour_cache_writes_are_priced_at_2x_input() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usage": {
                "input_tokens": 1000,
                "cache_creation_input_tokens": 1500,
                "cache_creation": {
                    "ephemeral_5m_input_tokens": 500,
                    "ephemeral_1h_input_tokens": 1000
                },
                "cache_read_input_tokens": 0,
                "output_tokens": 100
            }
        })))
        .expect(1)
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
            Some("claude-sonnet-4-6".to_owned()),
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
        "/anthropic/v1/messages",
        r#"{"model":"claude-sonnet-4-6","max_tokens":100,"messages":[]}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    // Sonnet 4.6: 1000 in @ $3 = 3000 + 500 5m write @ $3.75 = 1875
    // + 1000 1h write @ $6 = 6000 + 100 out @ $15 = 1500 -> 12_375 micros.
    assert_eq!(
        snap.known_cost_usd,
        CostUsd::try_from_micros(12_375).expect("cost")
    );
    assert!(snap.cost_authoritative);
}

#[tokio::test]
async fn premium_service_tiers_and_fast_speed_are_refused() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usage": { "input_tokens": 10, "output_tokens": 5 }
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usage": { "input_tokens": 10, "output_tokens": 5 }
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    let openai = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let anthropic = ProviderConfig {
        provider: Provider::Anthropic,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![openai, anthropic],
            None,
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    // OpenAI priority / scale tiers refused; auto allowed.
    for (body, expected) in [
        (
            r#"{"model":"gpt-5.2","service_tier":"priority"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"model":"gpt-5.2","service_tier":"scale"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"model":"gpt-5.2","service_tier":123}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"model":"gpt-5.2","service_tier":"auto"}"#,
            StatusCode::OK,
        ),
    ] {
        let (status, _) =
            socket_request(socket.path(), "POST", "/openai/v1/responses", body, &[]).await;
        assert_eq!(status, expected, "{body}");
    }

    // Anthropic fast speed refused; standard allowed.
    for (body, expected) in [
        (
            r#"{"model":"claude-sonnet-4-6","speed":"fast","max_tokens":10,"messages":[]}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"model":"claude-sonnet-4-6","service_tier":"priority","max_tokens":10,"messages":[]}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"model":"claude-sonnet-4-6","speed":"standard","service_tier":"standard_only","max_tokens":10,"messages":[]}"#,
            StatusCode::OK,
        ),
    ] {
        let (status, _) =
            socket_request(socket.path(), "POST", "/anthropic/v1/messages", body, &[]).await;
        assert_eq!(status, expected, "{body}");
    }
}

#[tokio::test]
async fn oversized_sse_line_fragment_usage_charges_at_least_request_estimate() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Upstream sends a >256 KiB SSE line echoing a tiny inner `"usage":{"input_tokens":1}`
    // (as in OpenAI `response.created` echoing a large tool schema), then holds the stream
    // open until the client disconnects before `response.completed`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().expect("local addr");
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut req_buf = vec![0u8; 4096];
        let _bytes = stream.read(&mut req_buf).await.expect("read req");
        let padding = "x".repeat(300 * 1024);
        let sse_line = format!(
            "data: {{\"type\":\"response.created\",\"response\":{{\"tools\":[{{\"desc\":\"{padding}\"}}],\"echo\":{{\"usage\":{{\"input_tokens\":1}}}}}}}}\n\n"
        );
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        stream
            .write_all(headers.as_bytes())
            .await
            .expect("write headers");
        let chunk = format!("{:x}\r\n{sse_line}\r\n", sse_line.len());
        stream
            .write_all(chunk.as_bytes())
            .await
            .expect("write chunk");
        stream.flush().await.expect("flush");
        drop(hold_rx.await);
    });

    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&format!("http://{addr}")).expect("url"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(50),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    // Request with max_output_tokens = 10_000 on gpt-5.2 ($14/MTok output -> >= $0.14 = 140_000 micros).
    let body = r#"{"model":"gpt-5.2","max_output_tokens":10000,"stream":true}"#;
    let mut client = tokio::net::UnixStream::connect(socket.path())
        .await
        .expect("connect");
    let req = format!(
        "POST /openai/v1/responses HTTP/1.1\r\nHost: proxy\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    client.write_all(req.as_bytes()).await.expect("write req");
    // Read until the oversized SSE line has been streamed through the proxy, then drop the client.
    let mut received = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    while received.len() < 300 * 1024 {
        let n = client.read(&mut buf).await.expect("read");
        assert!(n > 0, "unexpected EOF before oversized line arrived");
        received.extend_from_slice(&buf[..n]);
    }
    drop(client);
    hold_tx.send(()).expect("release mock server");
    server.await.expect("mock server task");

    // Wait briefly for ResponsePump::drop to settle the charge.
    for _ in 0..100 {
        if guard.usage_snapshot().in_flight == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let snap = guard.usage_snapshot();
    // Estimate for 10_000 output tokens on gpt-5.2 is 140_000 micros ($0.14),
    // far above the 1-token salvaged fragment (~2 micros).
    assert!(
        snap.known_cost_usd.as_micros() >= 140_000,
        "expected charge >= estimate (140_000 micros), got {snap:?}"
    );
    assert!(!snap.cost_authoritative, "{snap:?}");
}

#[tokio::test]
async fn google_usage_metadata_without_candidates_token_count_charges_output_estimate() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1beta/models/gemini-2.5-flash:generateContent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "candidates": [{ "finishReason": "STOP" }],
            "usageMetadata": { "promptTokenCount": 100 }
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::Google,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gemini-2.5-flash".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    // gemini-2.5-flash output is $2.50/MTok -> 10_000 maxOutputTokens = 25_000 micros.
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/google/v1beta/models/gemini-2.5-flash:generateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":10000}}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap = guard.usage_snapshot();
    assert!(!snap.cost_authoritative, "{snap:?}");
    assert!(
        snap.known_cost_usd.as_micros() >= 25_000,
        "expected output estimate >= 25_000 micros, got {snap:?}"
    );
}
