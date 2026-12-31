#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use factory_api::ApiDoc;
use factory_api::error::ProblemDetails;
use tower::ServiceExt;
use utoipa::OpenApi;

#[tokio::test]
async fn openapi_yaml_snapshot_matches_generated_spec() {
    let (_router, openapi) =
        common::build_router_and_openapi(common::api_state(common::lazy_store(), false));

    let apidoc = ApiDoc::openapi();
    let apidoc_schemas: BTreeSet<&str> = apidoc
        .components
        .as_ref()
        .map_or_default(|c| c.schemas.keys().map(String::as_str).collect());
    let router_schemas: BTreeSet<&str> = openapi
        .components
        .as_ref()
        .map_or_default(|c| c.schemas.keys().map(String::as_str).collect());
    let missing_schemas: Vec<&str> = router_schemas
        .difference(&apidoc_schemas)
        .copied()
        .collect();
    assert!(
        missing_schemas.is_empty(),
        "handler schemas missing from ApiDoc::openapi(): {missing_schemas:?}"
    );

    let declared_tags: BTreeSet<&str> = openapi
        .tags
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    let used_tags: BTreeSet<&str> = openapi
        .paths
        .paths
        .values()
        .flat_map(|item| {
            [
                &item.get,
                &item.put,
                &item.post,
                &item.delete,
                &item.options,
                &item.head,
                &item.patch,
                &item.trace,
            ]
            .into_iter()
            .flatten()
        })
        .flat_map(|op| op.tags.iter().flatten())
        .map(String::as_str)
        .collect();
    let missing_tags: Vec<&str> = used_tags.difference(&declared_tags).copied().collect();
    assert!(
        missing_tags.is_empty(),
        "operation tags missing from ApiDoc tags(): {missing_tags:?}"
    );

    let rendered = serde_saphyr::to_string(&openapi).expect("render OpenAPI YAML");

    assert!(
        rendered.contains("openapi: \"3.1.0\"") || rendered.contains("openapi: 3.1.0"),
        "expected OpenAPI 3.1.0 header, got:\n{}",
        rendered.lines().take(5).collect::<Vec<_>>().join("\n")
    );

    let snapshot_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../api/openapi.yaml");

    if std::env::var("UPDATE_OPENAPI").is_ok_and(|v| v == "1") {
        if let Some(parent) = snapshot_path.parent() {
            std::fs::create_dir_all(parent).expect("create api/ dir");
        }
        std::fs::write(&snapshot_path, &rendered).expect("write api/openapi.yaml snapshot");
        return;
    }

    let checked_in = std::fs::read_to_string(&snapshot_path).expect(
        "api/openapi.yaml missing; run `UPDATE_OPENAPI=1 cargo test -p factory-api --test contract`",
    );
    assert_eq!(
        checked_in, rendered,
        "api/openapi.yaml is out of date; run `UPDATE_OPENAPI=1 cargo test -p factory-api --test contract`"
    );
}

#[tokio::test]
async fn unmatched_route_404_names_method_and_path() {
    let (router, _) =
        common::build_router_and_openapi(common::api_state(common::lazy_store(), false));

    let resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header("x-request-id", "req-unmatched-404")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    let problem: ProblemDetails =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert!(
        problem.detail.contains("POST /api/v1/runs"),
        "detail must name the attempted route, got: {}",
        problem.detail
    );
    assert_eq!(problem.request_id.as_deref(), Some("req-unmatched-404"));
}

#[tokio::test]
async fn rejected_requests_answer_with_problem_details() {
    let (router, _) =
        common::build_router_and_openapi(common::api_state(common::lazy_store(), false));
    let json = "application/json";
    let oversize_yaml = serde_json::json!({ "workflow_yaml": "a".repeat(64 * 1024 + 1) });

    for (method, uri, content_type, body, expected) in [
        ("GET", "/v1/runs/not-a-uuid", json, String::new(), 400),
        ("GET", "/v1/runs?bogus=1", json, String::new(), 400),
        (
            "POST",
            "/v1/workflows/validate",
            "text/plain",
            "{}".to_owned(),
            415,
        ),
        (
            "POST",
            "/v1/workflows/validate",
            json,
            "a".repeat(256 * 1024 + 1),
            413,
        ),
        (
            "POST",
            "/v1/workflows/validate",
            json,
            oversize_yaml.to_string(),
            422,
        ),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::CONTENT_LENGTH, body.len())
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), expected, "{method} {uri}");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json",
            "{method} {uri} -> {expected}"
        );
        let problem: ProblemDetails =
            serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(problem.status, expected);
    }
}

#[tokio::test]
async fn workflow_validate_endpoint_and_invalid_run_yaml() {
    let (router, _) =
        common::build_router_and_openapi(common::api_state(common::lazy_store(), false));

    let valid_body = serde_json::json!({
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    });
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/workflows/validate")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(valid_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    let parsed: factory_api::dto::ValidateWorkflowApiResponse =
        serde_json::from_slice(&bytes).unwrap();
    assert!(parsed.valid);
    assert_eq!(parsed.name, "walking-skeleton");
    assert_eq!(parsed.start_at, "DraftPlan");
    assert_eq!(parsed.state_count, 5);
    assert_eq!(parsed.canonical_sha256.len(), 64);

    let invalid_body = serde_json::json!({
        "workflow_yaml": "version: '1'\nname: bad\nstart_at: Missing\nstates:\n  Done:\n    type: succeed\n",
    });
    let bad_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/workflows/validate")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(invalid_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let bad_run_body = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "test",
        "workflow_name": "bad",
        "workflow_yaml": "version: '99'\nname: bad\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n",
    });
    let bad_run_resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header("idempotency-key", "bad-dsl-run")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(bad_run_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_run_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
fn openapi_publishes_enforced_bounds_and_refused_filter_kinds() {
    // Issue #546: bounds the server enforces must be in the document, and
    // intake filter kinds the server always refuses must say so.
    let snapshot_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../api/openapi.yaml");
    let checked_in = std::fs::read_to_string(&snapshot_path).expect("api/openapi.yaml missing");
    let doc: serde_json::Value =
        serde_saphyr::from_str(&checked_in).expect("parse api/openapi.yaml");
    let schemas = &doc["components"]["schemas"];

    let retention = &schemas["PutTraceSettingsRequest"]["properties"]["retention_days"];
    assert_eq!(
        retention["minimum"], 1,
        "retention_days minimum: {retention}"
    );
    assert_eq!(
        retention["maximum"], 3_650,
        "retention_days maximum: {retention}"
    );

    let name = &schemas["CreateTraceDestinationRequest"]["properties"]["name"];
    assert_eq!(name["minLength"], 1, "trace destination name: {name}");
    assert_eq!(name["maxLength"], 64, "trace destination name: {name}");
    assert_eq!(name["pattern"], "^[a-z0-9][a-z0-9_-]*$", "{name}");
    let renamable = &schemas["UpdateTraceDestinationRequest"]["properties"]["name"];
    assert!(renamable.is_null(), "a destination is never renamed");

    let names = &schemas["BulkCreateRepositoriesRequest"]["properties"]["names"];
    assert_eq!(names["minItems"], 1, "bulk names: {names}");
    assert_eq!(names["maxItems"], 100, "bulk names: {names}");
    assert_eq!(
        names["items"]["pattern"], "^[A-Za-z0-9._-]+$",
        "bulk names items must publish the single-create name pattern: {names}"
    );
    assert_eq!(names["items"]["minLength"], 1, "bulk names items: {names}");
    assert_eq!(
        names["items"]["maxLength"], 100,
        "bulk names items: {names}"
    );

    let filter = &schemas["TriggerFilterDto"];
    let description = filter["description"].as_str().unwrap_or_default();
    assert!(
        description.contains("github_security_alert")
            && description.contains("external_source")
            && description.contains("not yet supported"),
        "TriggerFilterDto must say the refused kinds are not yet supported: {description}"
    );
}
