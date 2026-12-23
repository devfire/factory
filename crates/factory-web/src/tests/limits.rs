use super::*;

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
        .route("/ui/csrf", get(auth::csrf_endpoint))
        .route("/ui/workflows/validate", post(ui::workflow_validate))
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

#[tokio::test]
async fn login_page_links_to_github_oauth() {
    let app = test_app();
    let page = app
        .oneshot(
            Request::builder()
                .uri("/ui/login")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(page.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        body.contains("/auth/github"),
        "expected GitHub sign-in link, got: {body:.200}"
    );
    assert!(!body.contains("api_key"), "token login form must be gone");
    assert!(
        !body.contains("login.js"),
        "dead legacy login.js asset must not be referenced"
    );
}

#[tokio::test]
async fn login_rate_limit_keys_by_ip_not_port() {
    // Regression: keying on `SocketAddr::to_string()` (incl. ephemeral
    // port) gave every connection a fresh bucket; keying on the absent
    // `ConnectInfo` ("unknown") shared one bucket across all users.
    let app = Router::new()
        .route("/ui/login", post(|| async { "ok" }))
        .route_layer(axum_mw::from_fn_with_state(
            LoginRateLimiter::new(5, Vec::new()),
            login_rate_limit,
        ));
    let req = |ip: &str, port: u16| {
        Request::builder()
            .method("POST")
            .uri("/ui/login")
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                ip.parse().unwrap(),
                port,
            )))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    for port in 40_000..40_005 {
        let res = app.clone().oneshot(req("203.0.113.7", port)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "attempt from port {port}");
    }
    // Sixth attempt from the same IP on yet another port: over the limit.
    let res = app
        .clone()
        .oneshot(req("203.0.113.7", 40_999))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    // A different IP has its own bucket.
    let res = app.oneshot(req("198.51.100.9", 40_000)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[test]
fn login_rate_limiter_evicts_expired_entries() {
    let limiter = LoginRateLimiter::new(5, Vec::new());
    limiter.attempts.lock().unwrap().insert(
        "stale".to_owned(),
        (
            Instant::now()
                .checked_sub(Duration::from_secs(61))
                .expect("61s before now is representable"),
            5,
        ),
    );
    assert!(limiter.allowed("fresh"));
    assert!(
        !limiter.attempts.lock().unwrap().contains_key("stale"),
        "expired window must be evicted"
    );
}

#[test]
fn login_rate_limiter_is_hard_capped() {
    let limiter = LoginRateLimiter::new(5, Vec::new());
    for i in 0..MAX_TRACKED_IPS {
        assert!(limiter.allowed(&format!("ip-{i}")));
    }
    assert_eq!(
        limiter.attempts.lock().unwrap().len(),
        MAX_TRACKED_IPS,
        "map must not grow past the cap"
    );
    // A new IP past the cap evicts an existing entry instead of growing.
    assert!(limiter.allowed("overflow"));
    assert_eq!(limiter.attempts.lock().unwrap().len(), MAX_TRACKED_IPS);
}

#[test]
fn client_ip_ignores_forwarded_for_from_untrusted_peer() {
    // Spoofing guard: without a trusted-proxy CIDR the header is never
    // believed, so a client cannot pick its own bucket.
    let req = Request::builder()
        .uri("/ui/login")
        .header("x-forwarded-for", "203.0.113.9")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            "198.51.100.1".parse().unwrap(),
            40_000,
        )))
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(client_ip(&req, &[]), "198.51.100.1");
    let untrusted = [factory_api::IpCidr::parse("10.0.0.0/8").unwrap()];
    assert_eq!(client_ip(&req, &untrusted), "198.51.100.1");
}

#[test]
fn client_ip_resolves_forwarded_for_behind_trusted_proxy() {
    // Global-lockout regression: two clients behind one trusted proxy
    // must get distinct buckets, not share the proxy's.
    let trusted = [factory_api::IpCidr::parse("10.0.0.0/8").unwrap()];
    let req = |forwarded: &str| {
        Request::builder()
            .uri("/ui/login")
            .header("x-forwarded-for", forwarded)
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                "10.0.0.1".parse().unwrap(),
                40_000,
            )))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    assert_eq!(client_ip(&req("203.0.113.9"), &trusted), "203.0.113.9");
    assert_eq!(client_ip(&req("198.51.100.2"), &trusted), "198.51.100.2");
    // Trusted hops are skipped right-to-left; the first untrusted
    // address from the right is the client.
    assert_eq!(
        client_ip(&req("203.0.113.9, 10.0.0.2"), &trusted),
        "203.0.113.9"
    );
    // All hops trusted: the leftmost address is the client.
    assert_eq!(client_ip(&req("10.0.0.3, 10.0.0.2"), &trusted), "10.0.0.3");
}

#[test]
fn client_ip_buckets_ipv6_by_prefix_and_unmaps_ipv4() {
    let key = |ip: &str| {
        let req = Request::builder()
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                ip.parse().unwrap(),
                40_000,
            )))
            .body(axum::body::Body::empty())
            .unwrap();
        client_ip(&req, &[])
    };
    assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
    assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
    assert_eq!(key("::ffff:203.0.113.7"), key("203.0.113.7"));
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
