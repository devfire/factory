use super::*;
use crate::UiRoute;
use factory_api::ApiStateDeps;

#[tokio::test]
async fn script_json_escapes_and_csrf_validate_endpoints_work() {
    let safe =
        ui::SafeScriptJson::from_value(&serde_json::json!({ "s": "</script>\u{2028}\u{2029}" }))
            .unwrap();
    assert!(
        !safe.as_str().contains("</")
            && !safe.as_str().contains('\u{2028}')
            && !safe.as_str().contains('\u{2029}')
    );

    let auth_state = test_auth_state(test_store(), Arc::new(FakeClock::new()));
    let app = Router::new()
        .ui_route("/ui/csrf", get(auth::csrf_endpoint))
        .ui_route("/ui/workflows/validate", post(ui::workflow_validate))
        .route_layer(axum_mw::from_fn_with_state(
            auth_state,
            auth::require_ui_auth,
        ));
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/csrf")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let csrf = session_csrf();
    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/csrf")
                .header(header::COOKIE, browser_cookie())
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let val = app.clone().oneshot(Request::builder().method("POST").uri("/ui/workflows/validate")
        .header(header::COOKIE, browser_cookie())
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(r#"{"yaml":"version: \"1\"\nname: d\nstart_at: S\nstates:\n  S: { type: succeed }\n"}"#)).unwrap()).await.unwrap();
    assert_eq!(val.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(val.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["valid"], true);

    // `ApiJson` returns structured RFC 9457 JSON (`detail`) on 422 instead
    // of axum's plain-text rejection, so `workflow-editor.js` parses it cleanly.
    let bad = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/workflows/validate")
                .header(header::COOKIE, browser_cookie())
                .header("x-csrf-token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"unknown_field": true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(bad.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        bad_body["detail"].is_string(),
        "expected JSON detail: {bad_body}"
    );
}

#[test]
fn metric_method_normalizes_unknown_methods() {
    assert_eq!(metric_method(&axum::http::Method::GET), "GET");
    assert_eq!(metric_method(&axum::http::Method::POST), "POST");
    assert_eq!(metric_method(&axum::http::Method::DELETE), "DELETE");
    // Arbitrary HTTP/1.1 method tokens must not mint new metric series.
    assert_eq!(
        metric_method(&axum::http::Method::from_bytes(b"BREW").unwrap()),
        "OTHER"
    );
    assert_eq!(
        metric_method(&axum::http::Method::from_bytes(b"X-CUSTOM-999").unwrap()),
        "OTHER"
    );
}

#[tokio::test]
async fn capacity_pool_is_shared_across_routes() {
    use tokio::sync::{Notify, Semaphore};
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = crate::middleware::with_capacity_limits(
        Router::new()
            .ui_route(
                "/ui/slow",
                get({
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    move || {
                        let entered = Arc::clone(&entered);
                        let release = Arc::clone(&release);
                        async move {
                            entered.notify_one();
                            release.notified().await;
                        }
                    }
                }),
            )
            .ui_route("/ui/fast", get(|| async { StatusCode::OK })),
        Arc::new(Semaphore::new(1)),
        None,
    );
    let held = tokio::spawn({
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .uri("/ui/slow")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
        }
    });
    entered.notified().await;
    let probe = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/fast")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::SERVICE_UNAVAILABLE);
    release.notify_one();
    let res = held.await.unwrap().unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

struct ReadyNow;

#[async_trait]
impl factory_api::ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), factory_core::error::StoreError> {
        Ok(())
    }
}

fn mounted_test_app(
    identity_store: Arc<InMemoryIdentityStore>,
    clock: Arc<dyn Clock>,
) -> (Router, ApiState) {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused")
        .expect("valid lazy postgres url");
    let pg = Arc::new(factory_store_pg::PgStore::new(pool));
    let api_state = ApiState::new(ApiStateDeps {
        run_control: pg.clone(),
        run_store: pg.clone(),
        artifact_store: pg.clone(),
        identity_store,
        identity_provider: Arc::new(FakeProvider),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: pg.clone(),
        repository_store: pg.clone(),
        work_item_store: pg.clone(),
        intake_rule_store: pg.clone(),
        schedule_store: pg.clone(),
        webhook_store: pg.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: pg.clone(),
        trace_store: pg.clone(),
        trace_destination_store: pg.clone(),
        llm_provider_store: pg.clone(),
        mcp_store: pg,
        mcp_oauth: None,
        llm_enrollments: Arc::new(factory_core::llm_provider::LlmEnrollmentRegistry::new()),
        secret_sealer: None,
        clock,
        readiness: Arc::new(ReadyNow),
        config: factory_api::ApiConfig {
            local_login_enabled: true,
            github_login_enabled: true,
            ..factory_api::ApiConfig::default()
        },
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });
    let app = crate::mount_web_and_metrics(Router::new(), api_state.clone());
    (app, api_state)
}

fn peer_request(method: &str, uri: &str, peer: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            peer.parse().unwrap(),
            40_000,
        )))
}

fn assert_security_and_request_id(headers: &axum::http::HeaderMap) {
    assert_eq!(headers.get(&X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(headers.get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
    assert!(
        headers.contains_key("x-request-id"),
        "expected x-request-id header, got: {headers:?}"
    );
}

#[tokio::test]
async fn skills_sign_in_page_carries_security_headers() {
    let (app, _api_state) = mounted_test_app(test_store(), Arc::new(FakeClock::new()));
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ui/skills")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
    assert_eq!(
        res.headers().get(&X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        res.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(res.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
}

#[tokio::test]
async fn cross_origin_login_posts_do_not_spend_rate_limit_budget() {
    let store = Arc::new(InMemoryIdentityStore::new());
    let clock = Arc::new(FakeClock::new());
    let hash = factory_core::local_auth::hash_password("correct horse battery").unwrap();
    store
        .upsert_local_user("admin", &hash, clock.now())
        .await
        .unwrap();
    let (app, _api_state) = mounted_test_app(store, clock);

    let peer = "203.0.113.10";
    let csrf = auth::csrf_token_for("seed");
    let form_body =
        format!("username=admin&password=correct%20horse%20battery&next=%2Fui&csrf_token={csrf}");

    // Exceed the 5/min login_rate_limiter budget with cross-origin POSTs.
    for i in 0..8 {
        let req = peer_request("POST", "/ui/login/local", peer)
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(form_body.clone()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "cross-origin {i}");
        assert_security_and_request_id(res.headers());
    }

    // All 5 legitimate same-origin POSTs still succeed (not 429'd).
    for i in 0..5 {
        let req = peer_request("POST", "/ui/login/local", peer)
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "http://factory.internal")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, "factory_login_csrf=seed")
            .body(axum::body::Body::from(form_body.clone()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "same-origin {i}");
    }

    // The 6th legitimate same-origin POST hits 429 with security headers & request ID.
    let req = peer_request("POST", "/ui/login/local", peer)
        .header(header::HOST, "factory.internal")
        .header(header::ORIGIN, "http://factory.internal")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, "factory_login_csrf=seed")
        .body(axum::body::Body::from(form_body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_security_and_request_id(res.headers());
}

#[tokio::test]
async fn cross_origin_device_approve_posts_do_not_spend_rate_limit_budget() {
    let store = test_store();
    let clock = Arc::new(FakeClock::new());
    let (app, api_state) = mounted_test_app(store, clock);

    let peer = "203.0.113.20";
    let csrf = session_csrf();
    let code = api_state.auth_service().create_device_code().await.unwrap();
    let approve_body = format!(
        "user_code={}&tenant=github-user-111&csrf_token={csrf}",
        code.user_code
    );

    // Exceed the 30/min device_routes budget with cross-origin POSTs.
    for i in 0..35 {
        let req = peer_request("POST", "/auth/device/approve", peer)
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, browser_cookie())
            .body(axum::body::Body::from(approve_body.clone()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "cross-origin {i}");
        assert_security_and_request_id(res.headers());
    }

    // First legitimate same-origin POST succeeds (200 OK, not 429'd).
    let req = peer_request("POST", "/auth/device/approve", peer)
        .header(header::HOST, "factory.internal")
        .header(header::ORIGIN, "http://factory.internal")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, browser_cookie())
        .body(axum::body::Body::from(approve_body.clone()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Exhaust the remaining 29 slots of the 30/min legitimate budget.
    for i in 1..30 {
        let req = peer_request("POST", "/auth/device/approve", peer)
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "http://factory.internal")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, browser_cookie())
            .body(axum::body::Body::from(approve_body.clone()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_ne!(
            res.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "same-origin {i} unexpectedly rate-limited"
        );
    }

    // The 31st legitimate same-origin POST hits 429 with security headers & request ID.
    let req = peer_request("POST", "/auth/device/approve", peer)
        .header(header::HOST, "factory.internal")
        .header(header::ORIGIN, "http://factory.internal")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, browser_cookie())
        .body(axum::body::Body::from(approve_body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_security_and_request_id(res.headers());
}

#[tokio::test]
async fn favicon_is_served_unauthenticated_with_hardened_headers_and_linked() {
    let (app, _api_state) = mounted_test_app(test_store(), Arc::new(FakeClock::new()));

    let favicon = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/favicon.svg")
                .header(header::HOST, "factory.internal")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(favicon.status(), StatusCode::OK);
    assert_eq!(
        favicon.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/svg+xml; charset=utf-8"
    );
    assert_eq!(
        favicon.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    assert_eq!(
        favicon.headers().get(&X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        favicon.headers().get(&CSP_HEADER).unwrap(),
        "default-src 'none'; frame-ancestors 'none'"
    );
    let svg = axum::body::to_bytes(favicon.into_body(), usize::MAX)
        .await
        .unwrap();
    let svg = String::from_utf8(svg.to_vec()).unwrap();
    assert!(svg.starts_with("<svg "), "unexpected svg prefix: {svg:.60}");
    assert!(svg.contains("</svg>"));

    // Both strict and loopback CSP allow same-origin favicon images.
    assert!(STRICT_UI_CSP.contains("img-src 'self'"));
    assert!(loopback_csp(Some("8888")).contains("img-src 'self'"));

    let expected_link = r#"<link rel="icon" type="image/svg+xml" href="/ui/favicon.svg" />"#;
    let login = app
        .oneshot(
            Request::builder()
                .uri("/ui/login")
                .header(header::HOST, "factory.internal")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let login_html = axum::body::to_bytes(login.into_body(), usize::MAX)
        .await
        .unwrap();
    let login_html = String::from_utf8(login_html.to_vec()).unwrap();
    assert!(login_html.contains(expected_link));

    // Every standalone HTML layout links the same favicon.
    for (name, template) in [
        ("base.html", include_str!("../../templates/base.html")),
        ("login.html", include_str!("../../templates/login.html")),
        ("device.html", include_str!("../../templates/device.html")),
        (
            "device_approved.html",
            include_str!("../../templates/device_approved.html"),
        ),
        (
            "authorize_handoff.html",
            include_str!("../../templates/authorize_handoff.html"),
        ),
    ] {
        assert!(
            template.contains(expected_link),
            "{name} is missing favicon link"
        );
    }
}
