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
        .expect(1)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        r#"{"model":"disallowed","model":"gpt-5.2","messages":[]}"#,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn non_identity_content_encoding_fails_closed() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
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
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!guard.usage_snapshot().cost_authoritative);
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
