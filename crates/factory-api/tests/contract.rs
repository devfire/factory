#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{TimeZone, Utc};
use factory_api::auth::ApiKeyStore;
use factory_api::error::ProblemDetails;
use factory_api::{ApiConfig, ApiState, ReadinessCheck, build_router_and_openapi};
use factory_core::error::StoreError;
use factory_core::fake_store::FakeStore;
use factory_core::ids::{IdempotencyKey, RelativeArtifactPath};
use factory_core::model::{CreateRunRequest, RunLimits};
use factory_core::ports::{ArtifactStore, Clock, RunStore};
use secrecy::SecretString;
use tower::ServiceExt;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }
}

struct AlwaysReady;
#[async_trait]
impl ReadinessCheck for AlwaysReady {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

fn test_state(store: Arc<FakeStore>) -> ApiState {
    let keys = ApiKeyStore::from_spec(&SecretString::from(
        "alice:alice-secret-token,bob:bob-secret-token".to_owned(),
    ))
    .unwrap();
    ApiState {
        run_store: store.clone(),
        artifact_store: store,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(AlwaysReady),
        api_keys: Arc::new(keys),
        config: ApiConfig::default(),
        draining: Arc::new(AtomicBool::new(false)),
    }
}

#[test]
fn openapi_yaml_snapshot_matches_generated_spec() {
    let store = Arc::new(FakeStore::new());
    let (_router, openapi) = build_router_and_openapi(test_state(store));
    let rendered = openapi.to_yaml().expect("render OpenAPI YAML");

    assert!(
        rendered.contains("openapi: 3.1.0"),
        "expected OpenAPI 3.1.0 header"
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
async fn openapi_endpoints_and_problem_details_smoke() {
    let store = Arc::new(FakeStore::new());
    let (router, _openapi) = build_router_and_openapi(test_state(store.clone()));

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
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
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
    let nf_bytes = to_bytes(not_found_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let problem: ProblemDetails = serde_json::from_slice(&nf_bytes).unwrap();
    assert_eq!(problem.status, 404);
    assert_eq!(problem.error_type, "urn:factory:error:not-found");
    assert_eq!(problem.request_id.as_deref(), Some("req-smoke-404"));

    // Artifact download headers smoke check.
    let now = FixedClock.now();
    let run = store
        .create_run_idempotent(
            "alice",
            &IdempotencyKey::parse("art-smoke-run").unwrap(),
            &CreateRunRequest {
                workflow_name: "walking-skeleton".to_owned(),
                workflow_yaml: "version: '1'".to_owned(),
                repo_url: "https://github.com/org/repo.git".to_owned(),
                base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                prompt: "smoke".to_owned(),
                verify_command: vec![],
                model: None,
                limits: RunLimits::default(),
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();
    let task_id = store.list_tasks(run.id).await.unwrap()[0].id;
    let artifact = store
        .put_artifact(
            run.id,
            task_id,
            RelativeArtifactPath::parse("plans/plan.md").unwrap(),
            "text/markdown",
            b"# Plan".to_vec(),
            now,
        )
        .await
        .unwrap();

    let dl_resp = router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/artifacts/{}",
                    run.id.as_uuid(),
                    artifact.id.as_uuid()
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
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
        "attachment; filename=\"plan.md\""
    );
    assert!(dl_resp.headers().get(header::ETAG).is_some());
}
