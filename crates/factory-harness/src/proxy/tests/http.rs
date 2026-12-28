use super::*;

#[tokio::test]
async fn injects_real_key_and_forwards_allowed_model() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("authorization", format!("Bearer {REAL_KEY}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "resp_1", "usage": { "total_tokens": 3 } }),
            ),
        )
        .expect(1)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, 200);
    assert!(guard.token().contains("factory-proxy."));
}

#[tokio::test]
async fn duplicate_model_keys_forward_validated_body() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "resp_1", "usage": { "input_tokens": 1, "output_tokens": 1 } }),
            ),
        )
        .expect(2)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());

    // Duplicate `model` keys where the last key is allowlisted: the
    // forwarded body must be canonicalized so `"disallowed"` never reaches
    // a first-key-wins upstream.
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"disallowed","model":"gpt-5.2","messages":[]}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Same for duplicate `models` arrays.
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"models":["disallowed"],"models":["gpt-5.2"],"messages":[]}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Reversed order (disallowed last): rejected before reaching upstream.
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2","model":"disallowed","messages":[]}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let received = upstream
        .received_requests()
        .await
        .expect("wiremock records requests");
    assert_eq!(received.len(), 2);

    let first_raw = String::from_utf8(received[0].body.clone()).expect("utf8 body");
    assert!(
        !first_raw.contains("disallowed"),
        "disallowed duplicate key leaked upstream: {first_raw}"
    );
    let first_json: serde_json::Value = serde_json::from_str(&first_raw).expect("valid json");
    assert_eq!(first_json["model"], "gpt-5.2");

    let second_raw = String::from_utf8(received[1].body.clone()).expect("utf8 body");
    assert!(
        !second_raw.contains("disallowed"),
        "disallowed duplicate models key leaked upstream: {second_raw}"
    );
    let second_json: serde_json::Value = serde_json::from_str(&second_raw).expect("valid json");
    assert_eq!(second_json["models"], serde_json::json!(["gpt-5.2"]));
}

#[tokio::test]
async fn non_identity_content_encoding_fails_closed() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("accept-encoding", "identity"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "identity, gzip")
                .set_body_string("not really gzipped"),
        )
        .expect(1)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth), ("accept-encoding", "gzip, br")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!guard.usage_snapshot().cost_authoritative);
}

#[tokio::test]
async fn identity_content_encoding_case_insensitive_and_connection_headers_stripped() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("accept-encoding", "identity"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "Identity")
                .insert_header("connection", "x-internal-hop, keep-alive")
                .insert_header("x-internal-hop", "must-not-relay")
                .insert_header("x-request-id", "req-123")
                .set_body_json(serde_json::json!({
                    "id": "resp_1",
                    "usage": { "input_tokens": 10, "output_tokens": 5 }
                })),
        )
        .expect(1)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, raw_response) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let lower = raw_response.to_ascii_lowercase();
    assert!(
        !lower.contains("x-internal-hop"),
        "Connection-listed response header leaked: {raw_response}"
    );
    assert!(
        lower.contains("x-request-id: req-123"),
        "normal response header missing: {raw_response}"
    );
    assert!(guard.usage_snapshot().cost_authoritative);
}

#[tokio::test]
async fn bedrock_strips_sandbox_amz_headers_and_sigv4_signs_request() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/openai/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "chatcmpl_1",
            "usage": { "prompt_tokens": 100, "completion_tokens": 20 }
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    let region = factory_core::llm_bedrock::AwsRegion::parse("us-east-1").expect("valid region");
    let config = ProviderConfig {
        provider: Provider::Bedrock,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(""),
        bedrock: Some(BedrockAuth {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            session_token: Some(SecretString::from("real-session-token")),
            region,
        }),
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("amazon.nova-pro-v1:0".to_owned()),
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
        "/bedrock/openai/v1/chat/completions",
        &chat_body("amazon.nova-pro-v1:0"),
        &[
            ("x-amz-target", "evil.Target"),
            ("x-amz-date", "20000101T000000Z"),
            ("x-amz-security-token", "spoofed-token"),
            ("x-amz-bedrock-guardrailidentifier", "bypass"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let received = upstream
        .received_requests()
        .await
        .expect("wiremock records requests");
    let req = received.first().expect("one upstream request");
    assert!(req.headers.get("x-amz-target").is_none());
    assert!(
        req.headers
            .get("x-amz-bedrock-guardrailidentifier")
            .is_none()
    );
    assert_eq!(
        req.headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok()),
        Some("real-session-token")
    );
    let amz_date = req
        .headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .expect("signed x-amz-date");
    assert_ne!(amz_date, "20000101T000000Z");
    let auth = req
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .expect("sigv4 authorization");
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/"),
        "unexpected sigv4 auth header: {auth}"
    );
}

#[tokio::test]
async fn rejects_non_allowlisted_model() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-4o-mini"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn rejects_generation_requests_without_an_allowlisted_model() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let cases = [
        ("{}", StatusCode::BAD_REQUEST),
        ("not json", StatusCode::BAD_REQUEST),
        ("{\"model\":null}", StatusCode::BAD_REQUEST),
        ("{\"model\":\"\"}", StatusCode::BAD_REQUEST),
        ("{\"models\":[]}", StatusCode::BAD_REQUEST),
        (
            "{\"models\":[\"gpt-5.2\",\"gpt-4o-mini\"]}",
            StatusCode::FORBIDDEN,
        ),
    ];
    for (body, expected) in cases {
        let (status, _) = socket_request(
            socket.path(),
            "POST",
            "/openai/v1/responses",
            body,
            &[("authorization", &auth)],
        )
        .await;
        assert_eq!(status, expected, "body: {body}");
    }
}

#[tokio::test]
async fn strips_org_project_switching_headers() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("authorization", format!("Bearer {REAL_KEY}")))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("openai-organization", "evil-org"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[
            ("authorization", &auth),
            ("openai-organization", "evil-org"),
            ("openai-project", "evil-project"),
        ],
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn revoked_and_expired_tokens_are_rejected() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&upstream)
        .await;
    let (proxy, guard, socket) = start_proxy(&upstream);
    let socket_path = socket.path().to_path_buf();
    drop(guard);
    // Revoked: the guard's socket is aborted on drop, so no request can
    // even be served (there is no other listener to present a token to).
    assert!(
        tokio::net::UnixStream::connect(&socket_path).await.is_err(),
        "revoked grant socket must refuse connections"
    );

    let mut expired = proxy
        .mint(
            vec![ProviderConfig {
                provider: Provider::OpenAi,
                upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
                api_key: SecretString::from(REAL_KEY),
                bedrock: None,
            }],
            None,
            CostUsd::ZERO,
            Vec::new(),
            GrantLimits::default(),
            Duration::ZERO,
            "run/task".to_owned(),
        )
        .expect("mint expired");
    let expired_socket = serve_task_socket(&mut expired);
    let auth = format!("Bearer {}", expired.token());
    let (status, _) = socket_request(
        expired_socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_disallowed_route() {
    let upstream = MockServer::start().await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/images/generations",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rejects_traversal_encoded_and_wrong_method_routes() {
    let upstream = MockServer::start().await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    for (method, path) in [
        ("POST", "/openai/v1/files"),
        ("POST", "/openai/v1/chat%2fcompletions"),
        ("POST", "/openai/../v1/responses"),
        ("GET", "/openai/v1/responses"),
        ("POST", "/openai/v1/models"),
        ("POST", "/openai/v1/organization/usage"),
    ] {
        let (status, _) = socket_request(
            socket.path(),
            method,
            path,
            &chat_body("gpt-5.2"),
            &[("authorization", &auth)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} route must be refused"
        );
    }
}

#[test]
fn google_route_validates_model_segment_and_sse_alt() {
    let post = Method::POST;
    let good = "v1beta/models/gemini-2.5-flash:generateContent";
    assert!(Provider::Google.route_allowed(&post, good, None));
    assert!(Provider::Google.route_allowed(
        &post,
        "v1beta/models/gemini-2.5-flash:streamGenerateContent",
        Some("alt=sse")
    ));
    assert!(!Provider::Google.route_allowed(
        &post,
        "v1beta/models/gemini-2.5-flash:streamGenerateContent",
        None
    ));
    assert!(!Provider::Google.route_allowed(
        &post,
        "v1beta/models/gemini%2f..:generateContent",
        None
    ));
    assert!(!Provider::Google.route_allowed(&post, "v1beta/models/gemini-2.5-flash:delete", None));
    assert!(Provider::Google.route_allowed(&Method::GET, "v1beta/models", None));
}

#[tokio::test]
async fn google_drops_fieldmask_headers_and_non_alt_query_parameters() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1beta/models/gemini-2.5-flash:generateContent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1}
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
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/google/v1beta/models/gemini-2.5-flash:generateContent?alt=json&key=client&foo=bar",
        "{\"contents\":[]}",
        &[
            ("accept", "application/json"),
            ("x-goog-api-key", guard.token()),
            ("x-goog-fieldmask", "candidates,usageMetadata"),
            ("x-http-method-override", "POST"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let requests = upstream
        .received_requests()
        .await
        .expect("recorded requests");
    let request = requests.first().expect("forwarded Google request");
    assert_eq!(requests.len(), 1);
    assert_eq!(request.url.query(), Some("alt=json"));
    assert_eq!(request.headers["x-goog-api-key"], REAL_KEY);
    assert_eq!(request.headers["accept"], "application/json");
    assert_eq!(request.headers["content-type"], "application/json");
    assert!(!request.headers.contains_key("x-goog-fieldmask"));
    assert!(!request.headers.contains_key("x-http-method-override"));
    assert!(!request.headers.contains_key("authorization"));
}

#[tokio::test]
async fn rejects_openai_generation_limits_with_hosted_tools_enabled() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("authorization", format!("Bearer {REAL_KEY}")))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::with_mcp_egress_policy(
        &EgressNetworkPolicy::default(),
        vec![Provider::OpenAi],
    )
    .expect("proxy with hosted tools");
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
    for (field, value, reason) in [
        ("background", serde_json::json!(true), "background response"),
        ("store", serde_json::json!(true), "stored response"),
        (
            "service_tier",
            serde_json::json!("priority"),
            "premium service tier",
        ),
    ] {
        let mut body = serde_json::json!({"model": "gpt-5.2", "input": "hello"});
        body[field] = value;
        let (status, raw) = socket_request(
            socket.path(),
            "POST",
            "/openai/v1/responses",
            &body.to_string(),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{field}: {raw}");
        assert!(raw.contains(reason), "{field}: {raw}");
    }
    assert!(
        upstream
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );

    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"gpt-5.2","input":"hello","background":false,"store":false,"service_tier":"default","tools":[{"type":"web_search"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
