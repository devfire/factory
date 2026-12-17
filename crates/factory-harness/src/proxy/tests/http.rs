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
    let (proxy, guard) = start_proxy(&upstream).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", format!("Bearer {}", guard.token()))
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("proxied request");
    assert_eq!(resp.status(), 200);
    assert!(guard.token().contains("factory-proxy."));
}

#[tokio::test]
async fn rejects_non_allowlisted_model_and_unknown_token() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&upstream)
        .await;
    let (proxy, guard) = start_proxy(&upstream).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", format!("Bearer {}", guard.token()))
        .body(chat_body("gpt-4o-mini"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = client
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", "Bearer factory-proxy.deadbeef")
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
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
    let (proxy, guard) = start_proxy(&upstream).await;
    let token = guard.token().to_owned();
    drop(guard);
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", format!("Bearer {token}"))
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let expired = proxy
        .mint(
            vec![Provider::OpenAi],
            None,
            CostUsd::ZERO,
            Vec::new(),
            GrantLimits::default(),
            Duration::ZERO,
            "run/task".to_owned(),
        )
        .expect("mint expired");
    let resp = client
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", format!("Bearer {}", expired.token()))
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_disallowed_route() {
    let upstream = MockServer::start().await;
    let (proxy, guard) = start_proxy(&upstream).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/openai/v1/images/generations", proxy.base_url()))
        .header("authorization", format!("Bearer {}", guard.token()))
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rejects_traversal_encoded_and_wrong_method_routes() {
    let upstream = MockServer::start().await;
    let (proxy, guard) = start_proxy(&upstream).await;
    let client = reqwest::Client::new();
    let auth = format!("Bearer {}", guard.token());
    for (method, url) in [
        ("POST", format!("{}/openai/v1/files", proxy.base_url())),
        (
            "POST",
            format!("{}/openai/v1/chat%2fcompletions", proxy.base_url()),
        ),
        (
            "POST",
            format!("{}/openai/../v1/responses", proxy.base_url()),
        ),
        ("GET", format!("{}/openai/v1/responses", proxy.base_url())),
        ("POST", format!("{}/openai/v1/models", proxy.base_url())),
        (
            "POST",
            format!("{}/openai/v1/organization/usage", proxy.base_url()),
        ),
    ] {
        let resp = client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).expect("method"),
                url,
            )
            .header("authorization", &auth)
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{method} route must be refused"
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
