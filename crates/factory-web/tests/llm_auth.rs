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
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::forge::{
    ForgeAccountType, ForgeConnectApi, ForgeError, ForgeRepository, RepositoryGrant,
    VerifiedInstallation,
};
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::ids::CommitSha;
use factory_core::llm_crypto::{SecretDecryptionRing, canonical_aad};
use factory_core::llm_provider::{LlmEnrollmentRegistry, LlmProviderStore};
use factory_core::ports::Clock;
use factory_core::repository::{NewRepository, RepositorySettings};
use factory_store_pg::PgStore;
use secrecy::{ExposeSecret as _, SecretString};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{body_partial_json, method, path};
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

#[derive(Debug)]
struct InstallOnlyForge;

#[async_trait]
impl ForgeConnectApi for InstallOnlyForge {
    fn host(&self) -> &'static str {
        "github.com"
    }
    fn app_slug(&self) -> &'static str {
        "factory"
    }
    fn authorize_url(&self, state: &str, _: &str) -> url::Url {
        url::Url::parse_with_params("https://github.example/authorize", [("state", state)]).unwrap()
    }
    fn install_url(&self) -> url::Url {
        url::Url::parse("https://github.example/install").unwrap()
    }
    async fn verify_installations(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Vec<VerifiedInstallation>, ForgeError> {
        unimplemented!()
    }
    async fn find_repository(
        &self,
        _: i64,
        _: &str,
        _: &str,
    ) -> Result<ForgeRepository, ForgeError> {
        unimplemented!()
    }
    async fn list_installation_repositories(
        &self,
        _: i64,
    ) -> Result<Vec<ForgeRepository>, ForgeError> {
        unimplemented!()
    }
    async fn resolve_commit(&self, _: &RepositoryGrant, _: &str) -> Result<CommitSha, ForgeError> {
        unimplemented!()
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn installing_from_factory_starts_a_connect_on_return(pool: PgPool) {
    let (_store, router, _alice, _key) = setup(pool).await;
    let get = |cookie: String, query: &str| {
        Request::builder()
            .uri(format!("/auth/forge/github/setup?{query}"))
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    let session = format!("factory_session={ADMIN_BROWSER}");

    let (status, headers, body) = post_form(&router, "/auth/forge/github/install").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("https://github.example/install"), "{body}");
    let marker = headers[header::SET_COOKIE].to_str().unwrap();
    let marker = marker.split(';').next().unwrap();
    let installed = "installation_id=1&setup_action=install";

    let (status, headers, body) =
        send(&router, get(format!("{session}; {marker}"), installed)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("https://github.example/authorize?state="),
        "{body}"
    );
    assert!(
        headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // A bare link, someone else's marker, an unapproved request and a signed
    // out browser start nothing.
    for (cookie, query) in [
        (session.clone(), installed),
        (format!("{session}; factory_forge_install=other"), installed),
        (format!("{session}; {marker}"), "setup_action=request"),
        (marker.to_owned(), installed),
    ] {
        let (status, headers, _) = send(&router, get(cookie, query)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(location(&headers), "/ui/repositories");
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn disconnecting_from_the_page_drops_the_connection(pool: PgPool) {
    let (store, router, alice, _key) = setup(pool).await;
    let installation = VerifiedInstallation {
        installation_id: 42,
        account_id: 7,
        account_login: "acme".to_owned(),
        account_type: ForgeAccountType::Organization,
    };
    let connection = factory_core::repository::RepositoryStore::insert_connection(
        store.as_ref(),
        &alice,
        "github.com",
        &installation,
        FixedClock.now(),
    )
    .await
    .unwrap();
    // The page's live refetch must not list the installation again, which this
    // forge would refuse to do.
    let request = Request::get(format!(
        "/ui/repositories?connection={}&live=true",
        connection.id
    ))
    .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
    .body(Body::empty())
    .unwrap();
    let (status, _, body) = send(&router, request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("live=true&amp;connection="), "{body}");
    assert!(!body.contains("Register checked"), "{body}");
    let uri = format!("/ui/repositories/connections/{}/disconnect", connection.id);

    let (status, headers, _) = post_form(&router, &uri).await;

    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location(&headers), "/ui/repositories");
    let left = factory_core::repository::RepositoryStore::list_connections(store.as_ref(), &alice)
        .await
        .unwrap();
    assert_eq!(left.len(), 0);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn removing_from_the_page_deregisters_only_that_repository(pool: PgPool) {
    let (store, router, alice, _key) = setup(pool).await;
    let store = store.as_ref();
    let installation = VerifiedInstallation {
        installation_id: 42,
        account_id: 7,
        account_login: "acme".to_owned(),
        account_type: ForgeAccountType::Organization,
    };
    let connection = factory_core::repository::RepositoryStore::insert_connection(
        store,
        &alice,
        "github.com",
        &installation,
        FixedClock.now(),
    )
    .await
    .unwrap();
    let mut ids = Vec::new();
    for (forge_repository_id, name) in [(1, "widgets"), (2, "gadgets")] {
        let repository = NewRepository {
            connection_id: connection.id,
            forge_repository_id,
            owner: "acme".to_owned(),
            name: name.to_owned(),
            clone_url: format!("https://github.com/acme/{name}.git"),
            settings: RepositorySettings::default(),
        };
        let created = factory_core::repository::RepositoryStore::create_repository(
            store,
            &alice,
            &repository,
            FixedClock.now(),
        )
        .await
        .unwrap();
        ids.push(created.id);
    }
    let uri = format!("/ui/repositories/{}/remove", ids[0]);

    let (status, headers, _) = post_form(&router, &uri).await;

    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location(&headers), "/ui/repositories");
    let left =
        factory_core::repository::RepositoryStore::list_repositories(store, &alice, 10, None)
            .await
            .unwrap();
    assert_eq!(left.iter().map(|r| r.id).collect::<Vec<_>>(), [ids[1]]);
    let connections = factory_core::repository::RepositoryStore::list_connections(store, &alice)
        .await
        .unwrap();
    assert_eq!(connections.len(), 1);
}

async fn setup(pool: PgPool) -> (Arc<PgStore>, axum::Router, AuthContext, String) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_admin(&store).await;
    let mock = MockServer::start().await;
    // Body matcher: only a code exchange for the test code with the
    // PKCE method matches. A request with a wrong body gets wiremock's
    // 404, so the exchange fails and the callback cannot succeed — the
    // old method+path-only mock answered any body.
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/keys"))
        .and(body_partial_json(serde_json::json!({
            "code": "abc",
            "code_challenge_method": "S256",
        })))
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
    let state = ApiState::new(ApiStateDeps {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        identity_provider: Some(Arc::new(
            GithubProvider::new(
                "test-client-id".to_owned(),
                SecretString::from("test-client-secret"),
            )
            .expect("build GitHub provider"),
        )),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: store.clone(),
        repository_store: store.clone(),
        work_item_store: store.clone(),
        intake_rule_store: store.clone(),
        schedule_store: store.clone(),
        webhook_store: store.clone(),
        forge: Some(Arc::new(InstallOnlyForge)),
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: store.clone(),
        trace_store: store.clone(),
        trace_destination_store: store.clone(),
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
    });
    let router = factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    );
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

/// The authorize URL carried by the navigation page a connect form gets,
/// with the HTML escaping undone.
fn handoff_url(body: &str) -> String {
    let start = body.find("<a href=\"").expect("handoff link") + 9;
    let rest = &body[start..];
    rest[..rest.find('"').expect("handoff link end")].replace("&#38;", "&")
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

    // Connect form: a navigation page to the provider authorize URL.
    // A 303 would be a cross-origin redirect after a form submission,
    // which the strict form-action policy may block (issue #258).
    let (status, headers, body) = post_form(&router, "/auth/llm/openrouter/connect").await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::LOCATION).is_none());
    let authorize = handoff_url(&body);
    assert!(
        authorize.starts_with("https://openrouter.ai/auth?"),
        "handoff target: {authorize}"
    );
    assert!(authorize.contains("code_challenge_method=S256"));
    let state = state_param(&authorize);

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
    let (status, _, body) = post_form(&router, "/auth/llm/openrouter/connect").await;
    assert_eq!(status, StatusCode::OK);
    let state = state_param(&handoff_url(&body));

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

/// Regression (#226 + #235): a CLI user switched to an org tenant starts an
/// OAuth flow while the browser login session is still pinned to their personal
/// tenant. Switching the browser session via `POST /ui/tenant/switch` lets the
/// callback succeed under the org tenant, while keeping session expiry intact
/// and refusing non-member tenants / missing CSRF tokens.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn cli_org_oauth_callback_succeeds_after_browser_tenant_switch(pool: PgPool) {
    let (store, router, alice, _private_key) = setup(pool).await;
    let now = FixedClock.now();
    let org_id = Uuid::new_v4();
    let org_slug = "github-org-acme";
    sqlx::query(
        "INSERT INTO tenants (id, slug, display_name, kind, source_provider, source_external_group_id) \
         VALUES ($1, $2, 'Acme Org', 'group', 'github', 'acme')",
    )
    .bind(org_id)
    .bind(org_slug)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) \
         VALUES ($1, $2, 'admin', $3)",
    )
    .bind(org_id)
    .bind(alice.user_id)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "222".to_owned(),
                login: "bob".to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();

    let (org_cli, _) = sessions(&store, alice.user_id, org_id, "alice-org").await;
    let url = api_authorize(&router, "/v1/llm-providers/openrouter/authorize", &org_cli).await;
    let state = state_param(&url);

    // Before switching: personal-tenant browser session cannot complete the org callback.
    let (status, _, _) = callback_as(&router, &state, Some(ADMIN_BROWSER)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Bad CSRF is 403; non-member tenant is 404.
    let bad_csrf = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", "wrong")
        .body(Body::from(format!(r#"{{"slug":"{org_slug}"}}"#)))
        .unwrap();
    let (status, _, _) = send(&router, bad_csrf).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let non_member = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", csrf_for_admin())
        .body(Body::from(r#"{"slug":"github-user-222"}"#))
        .unwrap();
    let (status, _, _) = send(&router, non_member).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let before_session = store
        .resolve_session(&hash_session_token(ADMIN_BROWSER), now)
        .await
        .unwrap()
        .unwrap();

    // Switch the browser session to the org tenant via POST /ui/tenant/switch.
    let switch_req = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "slug={org_slug}&csrf_token={}&next=/ui/llm-providers",
            csrf_for_admin()
        )))
        .unwrap();
    let (status, headers, body) = send(&router, switch_req).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location(&headers), "/ui/llm-providers");
    let set_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let rotated = set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("factory_session=")
        .unwrap()
        .to_owned();
    assert!(!body.contains(&rotated));

    // Old browser token is revoked; new token carries org_id and preserves expiry.
    assert!(
        store
            .resolve_session(&hash_session_token(ADMIN_BROWSER), now)
            .await
            .unwrap()
            .is_none()
    );
    let after_session = store
        .resolve_session(&hash_session_token(&rotated), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_session.tenant_id, org_id);
    assert_eq!(after_session.expires_at, before_session.expires_at);

    // Now completing the CLI-initiated org OAuth callback succeeds.
    let (status, headers, body) = callback_as(&router, &state, Some(&rotated)).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location(&headers), "/ui/llm-providers");

    let org_ctx = AuthContext {
        user_id: alice.user_id,
        tenant_id: org_id,
        tenant_slug: org_slug.to_owned(),
        role: TenantRole::Admin,
        login: "alice".to_owned(),
    };
    assert_eq!(store.list_connections(&alice).await.unwrap(), Vec::new());
    assert_eq!(store.list_connections(&org_ctx).await.unwrap().len(), 1);
}

/// #476: declining at the provider consent screen must show why and
/// how to get back, not a bare "Missing code or state."
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn provider_refusal_shows_the_reason_and_a_way_back(pool: PgPool) {
    let (_store, router, _alice, _pk) = setup(pool).await;
    let request = Request::builder()
        .uri(
            "/auth/llm/openrouter/callback?error=access_denied\
             &error_description=You%20clicked%20cancel&state=does-not-matter",
        )
        .header(header::COOKIE, format!("factory_session={ADMIN_BROWSER}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(&router, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains("refused"),
        "refusal must name the reason: {body}"
    );
    assert!(
        body.contains(r#"href="/ui/llm-providers""#),
        "refusal must link back to the providers list: {body}"
    );
}
