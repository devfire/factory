#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::{TimeZone, Utc};
use factory_api::auth::{ApiKeyStore, AuthConfigError};
use factory_api::client::FactoryClient;
use factory_api::dto::{RunResponse, validate_base_commit_sha, validate_repo_url};
use factory_api::error::ProblemDetails;
use factory_api::{ApiConfig, ApiState, ReadinessCheck, build_router};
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

fn build_test_router(store: Arc<FakeStore>, allow_local_repos: bool) -> axum::Router {
    let keys = ApiKeyStore::from_spec(&SecretString::from(
        "alice:alice-secret-token,bob:bob-secret-token".to_owned(),
    ))
    .unwrap();
    build_router(ApiState {
        run_store: store.clone(),
        artifact_store: store,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(AlwaysReady),
        api_keys: Arc::new(keys),
        config: ApiConfig {
            allow_local_repos,
            ..ApiConfig::default()
        },
        draining: Arc::new(AtomicBool::new(false)),
    })
}

#[test]
fn api_key_store_fails_closed_and_redacts_debug() {
    assert_eq!(
        ApiKeyStore::from_spec(&SecretString::from("".to_owned())).unwrap_err(),
        AuthConfigError::EmptyKeyStore
    );
    assert_eq!(
        ApiKeyStore::from_spec(&SecretString::from("bad-no-colon".to_owned())).unwrap_err(),
        AuthConfigError::MalformedEntry
    );

    let secret = "super-sensitive-bearer-token-12345";
    let store = ApiKeyStore::from_spec(&SecretString::from(format!("alice:{secret}"))).unwrap();
    let store_dbg = format!("{store:?}");
    assert!(!store_dbg.contains(secret));

    let client = FactoryClient::new("http://127.0.0.1:8080", SecretString::from(secret)).unwrap();
    let client_dbg = format!("{client:?}");
    assert!(!client_dbg.contains(secret));
}

#[tokio::test]
async fn missing_or_invalid_bearer_token_returns_401_with_problem_details() {
    let router = build_test_router(Arc::new(FakeStore::new()), false);

    for auth_header in [None, Some("Basic dXNlcjpwYXNz"), Some("Bearer wrong-token")] {
        let mut req = Request::builder().uri("/v1/runs");
        if let Some(h) = auth_header {
            req = req.header(header::AUTHORIZATION, h);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers().get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let problem: ProblemDetails = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem.status, 401);
    }
}

#[tokio::test]
async fn unknown_json_fields_and_oversize_body_are_rejected() {
    let router = build_test_router(Arc::new(FakeStore::new()), false);

    // Unknown field rejected via #[serde(deny_unknown_fields)].
    let unknown_field_body = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "hello",
        "is_admin": true
    });
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "unknown-field-key")
                .body(Body::from(serde_json::to_vec(&unknown_field_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );

    // Body 1 byte over 256 KiB cap -> 413 Payload Too Large.
    let oversize = vec![b'a'; 256 * 1024 + 1];
    let resp_big = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "oversize-key")
                .body(Body::from(oversize))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn repo_url_and_base_commit_validation_enforces_trust_boundary() {
    // Allowed remote forms.
    assert!(validate_repo_url("https://github.com/org/repo.git", false).is_ok());
    assert!(validate_repo_url("ssh://git@github.com/org/repo.git", false).is_ok());
    assert!(validate_repo_url("git@github.com:org/repo.git", false).is_ok());

    // Rejected by default.
    assert!(validate_repo_url("file:///etc/passwd", false).is_err());
    assert!(validate_repo_url("/tmp/repo", false).is_err());
    assert!(validate_repo_url("--upload-pack=evil", false).is_err());
    assert!(validate_repo_url("https://token@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("https://user:pass@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("ssh://user:pass@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("git@github.com:../escape.git", false).is_err());

    // allow_local_repos = true permits local paths/file:// but STILL rejects leading '-' and https userinfo.
    assert!(validate_repo_url("/tmp/repo", true).is_ok());
    assert!(validate_repo_url("file:///tmp/repo", true).is_ok());
    assert!(validate_repo_url("--upload-pack=evil", true).is_err());
    assert!(validate_repo_url("https://token@github.com/org/repo.git", true).is_err());

    // base_commit_sha validation.
    assert!(validate_base_commit_sha("0123456789abcdef0123456789abcdef01234567").is_ok());
    assert!(validate_base_commit_sha("refs/heads/main").is_ok());
    assert!(validate_base_commit_sha("-flag").is_err());
    assert!(validate_base_commit_sha("refs/heads/a..b").is_err());
    assert!(validate_base_commit_sha("not-a-sha").is_err());
}

#[tokio::test]
async fn principal_scoped_idempotency_isolates_different_principals() {
    let router = build_test_router(Arc::new(FakeStore::new()), false);

    let payload = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "deploy-1"
    });

    let alice_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "deploy-1")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_resp.status(), StatusCode::CREATED);
    let alice_run: RunResponse = serde_json::from_slice(
        &to_bytes(alice_resp.into_body(), 64 * 1024).await.unwrap(),
    )
    .unwrap();

    // Bob uses the exact same idempotency key with a different prompt -> gets his own run (201), not Alice's or 409.
    let bob_payload = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "bob's different work"
    });
    let bob_resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer bob-secret-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "deploy-1")
                .body(Body::from(serde_json::to_vec(&bob_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_resp.status(), StatusCode::CREATED);
    let bob_run: RunResponse =
        serde_json::from_slice(&to_bytes(bob_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();

    assert_ne!(alice_run.id, bob_run.id);
}

#[tokio::test]
async fn artifact_download_enforces_run_consistency_and_sanitizes_disposition() {
    let store = Arc::new(FakeStore::new());
    let router = build_test_router(store.clone(), false);
    let now = FixedClock.now();

    let req = CreateRunRequest {
        workflow_name: "w".to_owned(),
        workflow_yaml: factory_api::dto::DEFAULT_WORKFLOW_YAML.to_owned(),
        repo_url: "https://github.com/org/repo.git".to_owned(),
        base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        prompt: "p".to_owned(),
        verify_command: vec![],
        model: None,
        limits: RunLimits::default(),
    };
    let run1 = store
        .create_run_idempotent("alice", &IdempotencyKey::parse("r1").unwrap(), &req, now)
        .await
        .unwrap()
        .into_inner();
    let run2 = store
        .create_run_idempotent("alice", &IdempotencyKey::parse("r2").unwrap(), &req, now)
        .await
        .unwrap()
        .into_inner();
    let task1 = store.list_tasks(run1.id).await.unwrap()[0].id;

    let art = store
        .put_artifact(
            run1.id,
            task1,
            RelativeArtifactPath::parse("out/evil\"name;x.txt").unwrap(),
            "text/plain",
            b"hello".to_vec(),
            now,
        )
        .await
        .unwrap();

    // Fetching run1's artifact under run2's URL -> 404.
    let mismatch = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/artifacts/{}",
                    run2.id.as_uuid(),
                    art.id.as_uuid()
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::NOT_FOUND);

    // Fetching under run1 sanitizes quotes and semicolons from filename.
    let ok = router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/artifacts/{}",
                    run1.id.as_uuid(),
                    art.id.as_uuid()
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let disp = ok
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(disp, "attachment; filename=\"evilnamex.txt\"");
}
