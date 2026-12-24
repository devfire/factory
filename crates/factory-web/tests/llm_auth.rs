#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::dto::OAuthAuthorizationResponse;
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
use tower::ServiceExt;
use uuid::Uuid;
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
        mcp_oauth: None,
        llm_enrollments: enrollments,
        secret_sealer: Some(sealer),
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::new(AtomicBool::new(false)),
    };
    let router = factory_web::mount_web_and_metrics(build_router(state.clone()), state);
    (store, router, alice, private_key.expose_secret().to_owned())
}

fn csrf_for_admin() -> String {
    let seed = hash_session_token(ADMIN_BROWSER);
    factory_web::auth::csrf_token_for(seed.as_str())
}

async fn send(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = router.clone().oneshot(request).await.unwrap();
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

async fn post_form(
    router: &axum::Router,
    uri: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        // The JSON mode these routes once had is gone.
        .header(header::ACCEPT, "application/json")
        .body(Body::from(format!(
            "csrf_token={}&next=/ui",
            csrf_for_admin()
        )))
        .unwrap();
    send(router, request).await
}

fn state_param(authorize_url: &str) -> String {
    url::Url::parse(authorize_url)
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == "state")
        .expect("state parameter")
        .1
        .into_owned()
}

fn location(headers: &axum::http::HeaderMap) -> &str {
    headers.get(header::LOCATION).unwrap().to_str().unwrap()
}

/// The provider's redirect, opened in a browser holding `session`.
async fn callback_as(
    router: &axum::Router,
    state: &str,
    session: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().uri(format!(
        "/auth/llm/openrouter/callback?code=abc&state={state}"
    ));
    if let Some(session) = session {
        builder = builder.header(header::COOKIE, format!("factory_session={session}"));
    }
    send(router, builder.body(Body::empty()).unwrap()).await
}

async fn callback(
    router: &axum::Router,
    state: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    callback_as(router, state, Some(ADMIN_BROWSER)).await
}

/// Starts a login over `/v1` with a CLI bearer token.
async fn api_authorize(router: &axum::Router, path: &str, token: &str) -> String {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, "127.0.0.1:8888")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let parsed: OAuthAuthorizationResponse = serde_json::from_str(&body).unwrap();
    parsed.authorize_url
}

/// A CLI and a browser session for `user_id` in `tenant_id`.
async fn sessions(store: &PgStore, user_id: Uuid, tenant_id: Uuid, name: &str) -> (String, String) {
    let now = FixedClock.now();
    let tokens = (
        format!("{name}-cli-token-1234567890"),
        format!("{name}-web-token-1234567890"),
    );
    for (token, kind) in [
        (&tokens.0, SessionKind::Cli),
        (&tokens.1, SessionKind::Browser),
    ] {
        store
            .create_session(&NewSession {
                token_sha256: hash_session_token(token),
                user_id,
                tenant_id,
                kind,
                expires_at: now + chrono::Duration::days(30),
                created_at: now,
            })
            .await
            .unwrap();
    }
    tokens
}

/// A login started over the API finishes only in the initiator's browser
/// session: a forwarded link attaches nothing anywhere.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn api_started_login_binds_to_the_initiating_user_and_tenant(pool: PgPool) {
    let (store, router, alice, _private_key) = setup(pool).await;
    let (alice_cli, alice_web) = sessions(&store, alice.user_id, alice.tenant_id, "alice").await;
    let bob = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "222".to_owned(),
                login: "bob".to_owned(),
                email: None,
            },
            &[],
            FixedClock.now(),
        )
        .await
        .unwrap();
    let (_, bob_own_web) = sessions(&store, bob.user_id, bob.personal_tenant_id, "bob").await;
    // Bob as a second admin of Alice's tenant, and Alice switched to Bob's.
    for (user_id, tenant_id) in [
        (bob.user_id, alice.tenant_id),
        (alice.user_id, bob.personal_tenant_id),
    ] {
        sqlx::query(
            "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) \
             VALUES ($1,$2,'admin',$3)",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(FixedClock.now())
        .execute(store.pool())
        .await
        .unwrap();
    }
    let (_, bob_in_alice) = sessions(&store, bob.user_id, alice.tenant_id, "bobshared").await;
    let (_, alice_in_bob) =
        sessions(&store, alice.user_id, bob.personal_tenant_id, "alicebob").await;

    let url = api_authorize(
        &router,
        "/v1/llm-providers/openrouter/authorize",
        &alice_cli,
    )
    .await;
    assert!(url.starts_with("https://openrouter.ai/auth?"), "{url}");
    assert!(url.contains("code_challenge_method=S256"), "{url}");
    let state = state_param(&url);

    let (status, _, _) = callback_as(&router, &state, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A CLI token is not a browser session.
    let (status, _, _) = callback_as(&router, &state, Some(&alice_cli)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for other in [&bob_own_web, &bob_in_alice, &alice_in_bob] {
        let (status, _, body) = callback_as(&router, &state, Some(other)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(store.list_connections(&alice).await.unwrap(), Vec::new());

    // None of that cancelled Alice's login.
    let (status, headers, body) = callback_as(&router, &state, Some(&alice_web)).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location(&headers), "/ui/llm-providers");
    let (status, _, _) = callback_as(&router, &state, Some(&alice_web)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let conns = store.list_connections(&alice).await.unwrap();
    assert_eq!(conns.len(), 1);

    // Relogin over the API replaces that connection's credential.
    let relogin = format!("/v1/llm-providers/{}/relogin", conns[0].id);
    let url = api_authorize(&router, &relogin, &alice_cli).await;
    let (status, _, body) = callback_as(&router, &state_param(&url), Some(&alice_web)).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let renewed = store.list_connections(&alice).await.unwrap();
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].id, conns[0].id);
    assert_ne!(renewed[0].secret_encrypted, conns[0].secret_encrypted);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn llm_connect_callback_flow_and_negotiation(pool: PgPool) {
    let (store, router, alice, private_key) = setup(pool).await;

    // Zero-JS form POST: 303 to the provider authorize URL.
    let (status, headers, _) = post_form(&router, "/auth/llm/openrouter/connect").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let authorize = location(&headers);
    assert!(
        authorize.starts_with("https://openrouter.ai/auth?"),
        "redirect target: {authorize}"
    );
    assert!(authorize.contains("code_challenge_method=S256"));
    let state = state_param(authorize);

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
    let (status, headers, _) = post_form(&router, "/auth/llm/openrouter/connect").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let state = state_param(location(&headers));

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
