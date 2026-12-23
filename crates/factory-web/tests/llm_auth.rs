#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::llm_openrouter::OpenRouterEnrollment;
use factory_api::{ApiConfig, ApiState, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::llm_crypto::{SecretDecryptionRing, canonical_aad};
use factory_core::llm_provider::{LlmEnrollmentRegistry, LlmProviderStore};
use factory_core::ports::Clock;
use factory_store_pg::PgStore;
use secrecy::{ExposeSecret as _, SecretString};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }
}

struct ReadyNow;
#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

const ADMIN_BROWSER: &str = "llm-admin-browser-token-123456";
const SENTINEL: &str = "sk-or-sentinel-do-not-leak";

async fn seed_admin(store: &PgStore) -> AuthContext {
    let now = FixedClock.now();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "111".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();
    store
        .create_session(&NewSession {
            token_sha256: hash_session_token(ADMIN_BROWSER),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now + chrono::Duration::days(30),
            created_at: now,
        })
        .await
        .unwrap();
    AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: "github-user-111".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    }
}

async fn setup(pool: PgPool) -> (Arc<PgStore>, axum::Router, AuthContext, String) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_admin(&store).await;
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/keys"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "key": SENTINEL })),
        )
        .mount(&mock)
        .await;
    // Keep the mock server alive for the test duration via a leak-free
    // handle: forget the server (test process exits after the suite).
    let mock_uri = mock.uri();
    std::mem::forget(mock);
    let (public_key, private_key) = factory_core::llm_crypto::generate_keypair();
    let sealer =
        factory_core::llm_crypto::SecretEncryption::from_base64("v1", &public_key).unwrap();
    let enrollments = Arc::new(
        LlmEnrollmentRegistry::new().register(Arc::new(
            OpenRouterEnrollment::with_keys_url(format!("{mock_uri}/api/v1/auth/keys"))
                .expect("build enrollment"),
        )),
    );
    let state = ApiState {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        identity_provider: Arc::new(
            GithubProvider::new(
                "test-client-id".to_owned(),
                SecretString::from("test-client-secret"),
            )
            .expect("build GitHub provider"),
        ),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: store.clone(),
        repository_store: store.clone(),
        forge: None,
        skill_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store.clone(),
        llm_enrollments: enrollments,
        secret_sealer: Some(sealer),
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        draining: Arc::new(AtomicBool::new(false)),
    };
    let router = factory_web::mount_web_and_metrics(
        build_router(state.clone()),
        state,
        Arc::new(factory_core::events::BroadcastEventBus::default()),
        CancellationToken::new(),
    );
    (store, router, alice, private_key.expose_secret().to_owned())
}

fn csrf_for_admin() -> String {
    let seed = hash_session_token(ADMIN_BROWSER);
    factory_web::auth::csrf_token_for(seed.as_str())
}

async fn post_form(
    router: &axum::Router,
    uri: &str,
    accept_json: bool,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if accept_json {
        builder = builder.header(header::ACCEPT, "application/json");
    }
    let resp = router
        .clone()
        .oneshot(
            builder
                .body(Body::from(format!(
                    "csrf_token={}&next=/ui",
                    csrf_for_admin()
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn state_cookie(headers: &axum::http::HeaderMap) -> String {
    let raw = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("factory_oauth_state="))
        .expect("state cookie planted");
    raw.trim_start_matches("factory_oauth_state=")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn callback(
    router: &axum::Router,
    state: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/auth/llm/openrouter/callback?code=abc&state={state}"
                ))
                .header(
                    header::COOKIE,
                    format!("factory_session={ADMIN_BROWSER}; factory_oauth_state={state}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn llm_connect_callback_flow_and_negotiation(pool: PgPool) {
    let (store, router, alice, private_key) = setup(pool).await;

    // Zero-JS form POST: 303 to the provider authorize URL, no JSON needed.
    let (status, headers, _) = post_form(&router, "/auth/llm/openrouter/connect", false).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        location.starts_with("https://openrouter.ai/auth?"),
        "redirect target: {location}"
    );
    assert!(location.contains("code_challenge_method=S256"));
    let state = state_cookie(&headers);

    // JSON negotiation: 200 {authorize_url} (fresh flow).
    let (status, _headers, body) = post_form(&router, "/auth/llm/openrouter/connect", true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("openrouter.ai/auth"), "{body}");

    // Callback completes the flow; sentinel never appears in responses.
    let (status, headers, body) = callback(&router, &state).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert!(!body.contains(SENTINEL));
    assert_eq!(
        headers.get(header::LOCATION).unwrap().to_str().unwrap(),
        "/ui"
    );

    // Replay fails (auth row consumed atomically).
    let (status, _, _) = callback(&router, &state).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Stored row: ciphertext only, opens under the worker ring with AAD.
    let conns = store.list_connections(&alice).await.unwrap();
    assert_eq!(conns.len(), 1);
    let conn = &conns[0];
    assert_eq!(conn.key_label.as_deref(), Some("factory-github-user-111"));
    let ciphertext = conn.secret_encrypted.clone().unwrap();
    assert_ne!(ciphertext, SENTINEL.as_bytes());
    assert!(!conn.display_name.contains(SENTINEL));
    let mut ring = SecretDecryptionRing::new();
    ring.insert_base64("v1", &private_key).unwrap();
    let aad = canonical_aad(conn.tenant_id, conn.id, "openrouter", "v1");
    let opened = ring.open("v1", &ciphertext, &aad).unwrap();
    assert_eq!(opened.expose_secret(), SENTINEL.as_bytes());
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn llm_callback_after_demotion_persists_nothing(pool: PgPool) {
    let (store, router, alice, _private_key) = setup(pool).await;
    let (status, headers, _) = post_form(&router, "/auth/llm/openrouter/connect", false).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let state = state_cookie(&headers);

    sqlx::query(
        "UPDATE tenant_memberships SET role = 'member' WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(alice.tenant_id)
    .bind(alice.user_id)
    .execute(store.pool())
    .await
    .unwrap();

    let (status, _, _body) = callback(&router, &state).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(store.list_connections(&alice).await.unwrap(), Vec::new());
}
