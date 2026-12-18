#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use factory_api::auth::{ApiKeyStore, AuthConfigError};
use factory_api::build_router;
use factory_api::client::FactoryClient;
use factory_api::dto::{RunResponse, validate_base_commit_sha, validate_repo_url};
use factory_api::error::ProblemDetails;
use secrecy::SecretString;
use sqlx::PgPool;
use tower::ServiceExt;

#[test]
fn api_key_store_fails_closed_and_redacts_debug() {
    assert_eq!(
        ApiKeyStore::from_spec(&SecretString::from(String::new())).unwrap_err(),
        AuthConfigError::EmptyKeyStore
    );
    assert_eq!(
        ApiKeyStore::from_spec(&SecretString::from("bad-no-colon".to_owned())).unwrap_err(),
        AuthConfigError::MalformedEntry
    );

    let secret = "super-sensitive-bearer-token-12345";
    let store = ApiKeyStore::from_spec(&SecretString::from(format!("alice:{secret}"))).unwrap();
    assert!(!format!("{store:?}").contains(secret));

    let client = FactoryClient::new("http://127.0.0.1:8080", SecretString::from(secret)).unwrap();
    assert!(!format!("{client:?}").contains(secret));
}

#[test]
fn api_key_digest_and_rotation_check() {
    let store = ApiKeyStore::from_spec(&SecretString::from(
        "alice:super-sensitive-bearer-token".to_owned(),
    ))
    .unwrap();
    let (principal, digest) = store
        .authenticate_with_digest("super-sensitive-bearer-token")
        .unwrap();
    assert_eq!(principal.as_str(), "alice");
    assert!(store.is_key_active(&principal, &digest));
    assert!(store.authenticate_with_digest("wrong-key").is_none());

    // After rotating alice's key (or reassigning to another principal), the old digest is rejected.
    let rotated = ApiKeyStore::from_spec(&SecretString::from(
        "alice:replacement-bearer-token-99999".to_owned(),
    ))
    .unwrap();
    assert!(!rotated.is_key_active(&principal, &digest));

    let reassigned = ApiKeyStore::from_spec(&SecretString::from(
        "bob:super-sensitive-bearer-token".to_owned(),
    ))
    .unwrap();
    assert!(!reassigned.is_key_active(&principal, &digest));
}

#[test]
fn api_key_store_rejects_short_and_duplicate_tokens() {
    assert_eq!(
        ApiKeyStore::from_spec(&SecretString::from("alice:short".to_owned())).unwrap_err(),
        AuthConfigError::TokenTooShort { principal: "alice".to_owned(), min: 24 }
    );
    let dup = "alice:token-123456789012345678,bob:token-123456789012345678";
    assert_eq!(
        ApiKeyStore::from_spec(&SecretString::from(dup.to_owned())).unwrap_err(),
        AuthConfigError::DuplicateToken { principal: "bob".to_owned() }
    );
    // Same principal may rotate multiple distinct tokens.
    assert!(ApiKeyStore::from_spec(&SecretString::from("alice:token-123456789012345678,alice:token-abcdefghijklmnopqrstuv".to_owned())).is_ok());
    assert!(FactoryClient::new("https://user:pass@127.0.0.1:8080", SecretString::from("token-123456789012345678")).is_err());
}

#[test]
fn repo_url_and_base_commit_validation_enforces_trust_boundary() {
    assert!(validate_repo_url("https://github.com/org/repo.git", false).is_ok());
    assert!(validate_repo_url("ssh://git@github.com/org/repo.git", false).is_ok());
    assert!(validate_repo_url("git@github.com:org/repo.git", false).is_ok());

    assert!(validate_repo_url("file:///etc/passwd", false).is_err());
    assert!(validate_repo_url("/tmp/repo", false).is_err());
    assert!(validate_repo_url("--upload-pack=evil", false).is_err());
    assert!(validate_repo_url("https://token@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("https://user:pass@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("ssh://user:pass@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("git@github.com:../escape.git", false).is_err());
    assert!(validate_repo_url("https://127.0.0.1/org/repo.git", false).is_err());
    assert!(validate_repo_url("https://169.254.169.254/latest/meta-data/", false).is_err());
    assert!(validate_repo_url("ssh://git@10.0.0.1/org/repo.git", false).is_err());
    assert!(validate_repo_url("ssh://-oProxyCommand=evil@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("ssh://git@-github.com/org/repo.git", false).is_err());

    assert!(validate_repo_url("/tmp/repo", true).is_ok());
    assert!(validate_repo_url("file:///tmp/repo", true).is_ok());
    assert!(validate_repo_url("--upload-pack=evil", true).is_err());
    assert!(validate_repo_url("https://token@github.com/org/repo.git", true).is_err());

    assert!(validate_base_commit_sha("0123456789abcdef0123456789abcdef01234567").is_ok());
    assert!(validate_base_commit_sha("refs/heads/main").is_ok());
    assert!(validate_base_commit_sha("-flag").is_err());
    assert!(validate_base_commit_sha("refs/heads/a..b").is_err());
    assert!(validate_base_commit_sha("not-a-sha").is_err());
}

#[tokio::test]
async fn auth_unknown_fields_and_oversize_body_are_rejected() {
    let router = build_router(common::api_state(common::lazy_store(), false));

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
        let problem: ProblemDetails =
            serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(problem.status, 401);
    }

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
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "unknown-field-key")
                .body(Body::from(serde_json::to_vec(&unknown_field_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Body 1 byte over 256 KiB cap -> 413 Payload Too Large.
    let resp_big = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "oversize-key")
                .body(Body::from(vec![b'a'; 256 * 1024 + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn principal_scoped_idempotency_isolates_different_principals(pool: PgPool) {
    let router = build_router(common::api_state(common::pg_store(pool), false));

    let payload = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "deploy-1",
        "workflow_name": "walking-skeleton",
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    });
    let alice_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "deploy-1")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_resp.status(), StatusCode::CREATED);
    let alice_run: RunResponse =
        serde_json::from_slice(&to_bytes(alice_resp.into_body(), 64 * 1024).await.unwrap())
            .unwrap();

    // Bob uses the exact same idempotency key with a different prompt -> gets his own run (201).
    let bob_payload = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "bob's different work",
        "workflow_name": "walking-skeleton",
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    });
    let bob_resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer bob-secret-token-12345678")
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
