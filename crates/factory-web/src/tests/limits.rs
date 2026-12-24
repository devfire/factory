use super::*;
use crate::UiRoute;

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
