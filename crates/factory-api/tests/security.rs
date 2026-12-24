#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use factory_api::auth::LoginAllowlist;
use factory_api::client::FactoryClient;
use factory_api::dto::{RunResponse, validate_base_commit_sha, validate_repo_url};
use factory_api::error::ProblemDetails;
use secrecy::SecretString;
use sqlx::PgPool;
use tower::ServiceExt;

#[test]
fn client_debug_redacts_token_and_rejects_userinfo_url() {
    let secret = "super-sensitive-bearer-token-12345";
    let client = FactoryClient::new("http://127.0.0.1:8080", SecretString::from(secret)).unwrap();
    assert!(!format!("{client:?}").contains(secret));
    assert!(
        FactoryClient::new(
            "https://user:pass@127.0.0.1:8080",
            SecretString::from(secret)
        )
        .is_err()
    );
}

#[test]
fn login_allowlist_fails_closed_without_configuration() {
    assert!(LoginAllowlist::parse(None, None, false).is_err());
    assert!(LoginAllowlist::parse(Some("alice"), None, false).is_err());
    assert!(LoginAllowlist::parse(None, Some("devfire"), false).is_err());
    assert!(LoginAllowlist::parse(Some("111"), None, false).is_ok());
    assert!(LoginAllowlist::parse(None, None, true).is_ok());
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
    assert!(validate_repo_url("ssh://git@169.254.169.254/org/repo.git", false).is_err());
    assert!(validate_repo_url("ssh://-oProxyCommand=evil@github.com/org/repo.git", false).is_err());
    assert!(validate_repo_url("ssh://git@-github.com/org/repo.git", false).is_err());

    assert!(validate_repo_url("/tmp/repo", true).is_ok());
    assert!(validate_repo_url("file:///tmp/repo", true).is_ok());
    assert!(validate_repo_url("--upload-pack=evil", true).is_err());
    assert!(validate_repo_url("https://token@github.com/org/repo.git", true).is_err());

    assert!(validate_base_commit_sha("0123456789abcdef0123456789abcdef01234567").is_ok());
    assert!(validate_base_commit_sha("refs/heads/main").is_err());
    assert!(validate_base_commit_sha("-flag").is_err());
    assert!(validate_base_commit_sha("refs/heads/a..b").is_err());
    assert!(validate_base_commit_sha("not-a-sha").is_err());
}

#[tokio::test]
async fn auth_unknown_fields_and_oversize_body_are_rejected() {
    let router = common::build_router(common::api_state(common::lazy_store(), false));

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
        assert_eq!(
            resp.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let problem: ProblemDetails =
            serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(problem.status, 401);
    }

    // Cookie-only auth on /v1 is rejected: /v1 accepts Bearer CLI sessions only.
    let cookie_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(
                    header::COOKIE,
                    "factory_session=alice-secret-token-12345678",
                )
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "cookie-auth-key")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cookie_resp.status(), StatusCode::UNAUTHORIZED);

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
    // Actor labels (alice/bob logins from seeded CLI sessions) scope idempotency.
    let router = common::build_router(common::api_state_pg(common::pg_store(pool), false).await);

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

/// Phase-2 acceptance: alice's run is invisible to bob over HTTP, and
/// vice versa — every read/action path answers 404 (no existence oracle).
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn cross_tenant_run_access_returns_404_both_ways(pool: PgPool) {
    let router = common::build_router(common::api_state_pg(common::pg_store(pool), false).await);

    let mut payload = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "alice work",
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
                .header("idempotency-key", "xt-alice-1")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_resp.status(), StatusCode::CREATED);
    let alice_run: RunResponse =
        serde_json::from_slice(&to_bytes(alice_resp.into_body(), 64 * 1024).await.unwrap())
            .unwrap();

    payload["prompt"] = serde_json::json!("bob work");
    let bob_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer bob-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "xt-bob-1")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_resp.status(), StatusCode::CREATED);
    let bob_run: RunResponse =
        serde_json::from_slice(&to_bytes(bob_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();

    // (token, foreign_run, own_run): every path must 404 for the foreign
    // run and succeed for the caller's own run where applicable.
    for (token, foreign, own) in [
        ("bob-secret-token-12345678", alice_run.id, bob_run.id),
        ("alice-secret-token-12345678", bob_run.id, alice_run.id),
    ] {
        for uri in [
            format!("/v1/runs/{foreign}"),
            format!("/v1/runs/{foreign}/events"),
            format!("/v1/runs/{foreign}/artifacts"),
            format!("/v1/runs/{foreign}/plan"),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&uri)
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "GET {uri} must 404 cross-tenant"
            );
        }
        // Approval decision on a foreign run: 404, not 409/403.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/runs/{foreign}/approvals/decision"))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("idempotency-key", "xt-decide")
                    .body(Body::from(format!(
                        r#"{{"decision":"approve","approval_id":"{foreign}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "decision on foreign run must 404"
        );
        // Own run detail still works.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/runs/{own}"))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "own run detail must succeed");
        // List contains only the caller's own run.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/runs")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let list: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let ids: Vec<String> = list["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            ids,
            vec![own.to_string()],
            "list must contain only own runs"
        );
        assert!(!ids.iter().any(|id| id == &foreign.to_string()));
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn membership_audit_is_an_admin_only_tenant_scoped_envelope(pool: PgPool) {
    let store = common::pg_store(pool);
    let router = common::build_router(common::api_state_pg(store.clone(), false).await);
    let alice = common::seeded_auth(&store, "111", "alice").await;
    let bob = common::seeded_auth(&store, "222", "bob").await;
    let get = async |tenant: uuid::Uuid, query: &str, token: &str| {
        let request = Request::builder()
            .uri(format!("/v1/tenants/{tenant}/membership-audit{query}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        )
    };

    let (status, body) = get(alice.tenant_id, "", common::ALICE_TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["events"].is_array(), "{body}");

    let (status, body) = get(alice.tenant_id, "", common::BOB_TOKEN).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body.get("events").is_none());
    let (status, _) = get(bob.tenant_id, "", common::ALICE_TOKEN).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for query in ["?limit=0", "?limit=201"] {
        let (status, _) = get(alice.tenant_id, query, common::ALICE_TOKEN).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{query}");
    }
}
