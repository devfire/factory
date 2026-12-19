#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use factory_api::{ApiDoc, build_router_and_openapi};
use factory_api::error::ProblemDetails;
use factory_core::ids::{IdempotencyKey, RelativeArtifactPath};
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{ArtifactStore, Clock, RunStore};
use sqlx::PgPool;
use tower::ServiceExt;
use utoipa::OpenApi;

#[tokio::test]
async fn openapi_yaml_snapshot_matches_generated_spec() {
    let (_router, openapi) =
        build_router_and_openapi(common::api_state(common::lazy_store(), false));

    let apidoc = ApiDoc::openapi();
    let apidoc_schemas: BTreeSet<&str> = apidoc
        .components
        .as_ref()
        .map(|c| c.schemas.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let router_schemas: BTreeSet<&str> = openapi
        .components
        .as_ref()
        .map(|c| c.schemas.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let missing_schemas: Vec<&str> = router_schemas.difference(&apidoc_schemas).copied().collect();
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
    let (router, _) = build_router_and_openapi(common::api_state(common::lazy_store(), false));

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
async fn workflow_validate_endpoint_and_invalid_run_yaml() {
    let (router, _) = build_router_and_openapi(common::api_state(common::lazy_store(), false));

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

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn openapi_problem_details_and_artifact_download_smoke(pool: PgPool) {
    let store = common::pg_store(pool);
    let (router, _) = build_router_and_openapi(common::api_state_pg(store.clone(), false).await);

    let yaml_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openapi.yaml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(yaml_resp.status(), StatusCode::OK);
    let yaml_body = to_bytes(yaml_resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(std::str::from_utf8(&yaml_body).unwrap().contains("3.1.0"));

    let json_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::OK);
    let json_body = to_bytes(json_resp.into_body(), 1024 * 1024).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&json_body).unwrap();
    assert_eq!(parsed["openapi"], "3.1.0");

    // 404 returns RFC 9457 application/problem+json with request_id.
    let missing_id = uuid::Uuid::new_v4();
    let not_found_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{missing_id}"))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header("x-request-id", "req-smoke-404")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        not_found_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    let problem: ProblemDetails = serde_json::from_slice(
        &to_bytes(not_found_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(problem.status, 404);
    assert_eq!(problem.error_type, "urn:factory:error:not-found");
    assert_eq!(problem.request_id.as_deref(), Some("req-smoke-404"));

    // Artifact download: run consistency, nosniff, ETag, and sanitized Content-Disposition.
    let auth = common::seeded_auth(&store, "111", "alice").await;
    let now = common::FixedClock.now();
    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        repo_url: "https://github.com/org/repo.git".to_owned(),
        base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        prompt: "smoke".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
    };
    let run1 = store
        .create_run_idempotent(&auth, &IdempotencyKey::parse("art-r1").unwrap(), &req, now)
        .await
        .unwrap()
        .into_inner();
    let run2 = store
        .create_run_idempotent(&auth, &IdempotencyKey::parse("art-r2").unwrap(), &req, now)
        .await
        .unwrap()
        .into_inner();
    let task_id = store.list_tasks(&auth, run1.id).await.unwrap()[0].id;
    let artifact = store
        .put_artifact(
            &auth,
            run1.id,
            task_id,
            RelativeArtifactPath::parse("plans/evil\"name;x.md").unwrap(),
            "text/markdown",
            b"# Plan".to_vec(),
            now,
        )
        .await
        .unwrap();

    // Cross-run artifact access returns 404.
    let mismatch = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/artifacts/{}",
                    run2.id.as_uuid(),
                    artifact.id.as_uuid()
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::NOT_FOUND);

    let dl_resp = router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/artifacts/{}",
                    run1.id.as_uuid(),
                    artifact.id.as_uuid()
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        dl_resp.headers().get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment; filename=\"evilnamex.md\""
    );
    assert!(dl_resp.headers().get(header::ETAG).is_some());
}
