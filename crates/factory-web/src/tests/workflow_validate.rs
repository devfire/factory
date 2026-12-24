use super::*;
use crate::UiRoute;

async fn validate(request: serde_json::Value, status: StatusCode) -> serde_json::Value {
    let app = Router::new()
        .ui_route("/ui/workflows/validate", post(ui::workflow_validate))
        .route_layer(axum_mw::from_fn_with_state(
            test_auth_state(test_store(), Arc::new(FakeClock::new())),
            auth::require_ui_auth,
        ));
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/workflows/validate")
                .header(header::COOKIE, browser_cookie())
                .header("x-csrf-token", session_csrf())
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), status);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn invalid_drafts_still_convert_between_yaml_and_definition() {
    // `Orphan` is unreachable: the normal state of a half-built graph.
    let yaml = "version: \"1\"\nname: d\nstart_at: S\nstates:\n  S: { type: succeed }\n  Orphan: { type: succeed }\n";
    let refused = StatusCode::UNPROCESSABLE_ENTITY;
    let parsed = validate(serde_json::json!({ "yaml": yaml }), refused).await;
    assert_eq!(parsed["type"], "urn:factory:error:validation-failed");
    assert!(parsed["detail"].as_str().unwrap().contains("`Orphan`"));
    assert_eq!(parsed["def"]["states"]["Orphan"]["type"], "succeed");

    let generated = validate(serde_json::json!({ "def": parsed["def"] }), refused).await;
    assert!(generated["detail"].is_string());
    assert!(generated["yaml"].as_str().unwrap().contains("Orphan"));
    assert!(generated.get("canonical_sha256").is_none());
}

#[tokio::test]
async fn unreadable_yaml_reports_only_the_error() {
    let body = validate(
        serde_json::json!({ "yaml": "states: [" }),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    assert!(body["detail"].is_string());
    assert!(body.get("def").is_none());
}
