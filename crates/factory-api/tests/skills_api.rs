#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use factory_api::build_router;
use sqlx::PgPool;
use tower::ServiceExt;

const SKILL_MD: &str = "---\nname: api-skill\ndescription: From API\n---\n# API\n\nBody.\n";

async fn request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn skills_api_crud_and_tenant_isolation(pool: PgPool) {
    let store = common::pg_store(pool);
    let state = common::api_state_pg(store.clone(), false).await;
    let app = build_router(state);

    // Create (owner of personal tenant is admin).
    let (status, body) = request(
        &app,
        "POST",
        "/v1/skills",
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "markdown": SKILL_MD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["name"], "api-skill");
    assert!(body["markdown"].as_str().unwrap().contains("# API"));
    let id = body["id"].as_str().unwrap().to_owned();

    // Duplicate name conflicts.
    let (status, _) = request(
        &app,
        "POST",
        "/v1/skills",
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "markdown": SKILL_MD })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Unknown fields and invalid documents are rejected.
    let (status, _) = request(
        &app,
        "POST",
        "/v1/skills",
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "markdown": SKILL_MD, "is_admin": true })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = request(
        &app,
        "POST",
        "/v1/skills",
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "markdown": "no frontmatter" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // List + get for the owner; bob's tenant sees neither.
    let (status, body) = request(&app, "GET", "/v1/skills", common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["skills"].as_array().unwrap().len(), 1);
    let (status, _) = request(
        &app,
        "GET",
        &format!("/v1/skills/{id}"),
        common::BOB_TOKEN,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = request(&app, "GET", "/v1/skills", common::BOB_TOKEN, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["skills"].as_array().unwrap().len(), 0);

    // Patch description, then delete.
    let (status, body) = request(
        &app,
        "PATCH",
        &format!("/v1/skills/{id}"),
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "description": "Updated" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["description"], "Updated");
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/v1/skills/{id}"),
        common::ALICE_TOKEN,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = request(
        &app,
        "GET",
        &format!("/v1/skills/{id}"),
        common::ALICE_TOKEN,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
