use super::*;

/// Switching tenant must not restart the session lifetime (#188): one hour
/// before expiry, the rotated session has one hour left, not twelve.
#[tokio::test]
async fn tenant_switch_keeps_original_session_expiry() {
    let store = test_store();
    let clock = Arc::new(FakeClock::new());
    let expires_at = clock.now() + chrono::Duration::hours(12);
    clock.advance_secs(11 * 3600);
    let app = Router::new()
        .route("/auth/tenant/switch", post(oauth::tenant_switch))
        .with_state(test_auth_state(
            Arc::clone(&store),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));

    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/tenant/switch")
                .header(header::COOKIE, browser_cookie())
                .header("x-csrf-token", session_csrf())
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"slug":"github-user-111"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    let cookie = res.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("Max-Age=3600"), "{cookie}");
    let token = cookie
        .strip_prefix("factory_session=")
        .and_then(|rest| rest.split(';').next())
        .unwrap();
    let rotated = store
        .resolve_session(&hash_session_token(token), clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.expires_at, expires_at);
}
