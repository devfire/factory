#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod conformance;
pub mod delay_store;
pub mod driver;
pub mod fakes;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use axum::Router;
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck};
use factory_core::error::StoreError;
use factory_core::identity::{ExternalIdentity, IdentityStore, NewSession, SessionKind};
use factory_core::ports::Clock;
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// `factory_api::build_router`, with every response checked against the spec.
/// Tests must build routers through here, or their responses go unchecked.
pub fn build_router(state: ApiState) -> Router {
    conformance::conforming(
        factory_api::build_router(state).expect("test OpenAPI document serializes"),
    )
}

/// [`build_router`] that also returns the generated document.
pub fn build_router_and_openapi(state: ApiState) -> (Router, utoipa::openapi::OpenApi) {
    let (router, openapi) =
        factory_api::build_router_and_openapi(state).expect("test OpenAPI document serializes");
    (conformance::conforming(router), openapi)
}

pub struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }
}

pub struct ToggleReadiness(pub Arc<AtomicBool>);
#[async_trait]
impl ReadinessCheck for ToggleReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        if self.0.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(StoreError::Backend {
                message: "db down".to_owned(),
                source: None,
            })
        }
    }
}

/// Returns a `PgStore` backed by a lazy pool that never connects unless a query is executed.
/// Use only for tests that exercise middleware/validation/OpenAPI without touching Postgres.
pub fn lazy_store() -> Arc<PgStore> {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused")
        .expect("valid lazy postgres url");
    Arc::new(PgStore::new(pool))
}

pub fn pg_store(pool: PgPool) -> Arc<PgStore> {
    Arc::new(PgStore::new(pool))
}

pub const ALICE_TOKEN: &str = "alice-secret-token-12345678";
pub const BOB_TOKEN: &str = "bob-secret-token-12345678";

pub fn test_allowlist() -> Arc<LoginAllowlist> {
    Arc::new(LoginAllowlist::parse(None, None, true).unwrap())
}

pub fn test_provider() -> Arc<factory_api::github::GithubProvider> {
    Arc::new(
        GithubProvider::new(
            "test-client-id".to_owned(),
            SecretString::from("test-client-secret"),
        )
        .expect("build GitHub provider"),
    )
}

/// Fixed-clock instant used by all test state.
pub fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
}

/// Seeds a GitHub identity plus a CLI-kind session for `token` in a real
/// test database (the API authenticates Bearer tokens against `sessions`).
pub async fn seed_cli_session(store: &PgStore, subject: &str, login: &str, token: &str) {
    let now = fixed_now();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();
    store
        .create_session(&NewSession {
            token_sha256: hash_session_token(token),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + chrono::Duration::days(30),
            created_at: now,
        })
        .await
        .unwrap();
}

/// In-memory identity store seeded with alice+bob CLI sessions, so auth
/// succeeds identically for lazy-store and real-PG run-store tests.
pub fn seeded_memory_identity() -> Arc<factory_core::identity_memory::InMemoryIdentityStore> {
    let store = factory_core::identity_memory::InMemoryIdentityStore::new();
    let now = fixed_now();
    let expires = now + chrono::Duration::days(30);
    let _alice_id = store.seed_cli_session("111", "alice", ALICE_TOKEN, expires, now);
    let _bob_id = store.seed_cli_session("222", "bob", BOB_TOKEN, expires, now);
    Arc::new(store)
}

pub fn api_state(store: Arc<PgStore>, allow_local_repos: bool) -> ApiState {
    api_state_with_readiness(
        store,
        allow_local_repos,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
    )
}

/// Real-PG variant: seeds alice+bob sessions into Postgres and uses the
/// `PgStore` itself as the identity store, so actor/tenant FKs written by
/// tenant-scoped creates resolve against real users/tenants rows.
pub async fn api_state_pg(store: Arc<PgStore>, allow_local_repos: bool) -> ApiState {
    seed_cli_session(&store, "111", "alice", ALICE_TOKEN).await;
    seed_cli_session(&store, "222", "bob", BOB_TOKEN).await;
    let mut deps = api_state_deps(
        store.clone(),
        allow_local_repos,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
    );
    deps.identity_store = store;
    ApiState::new(deps)
}

/// `AuthContext` for a PG-seeded test user (direct store calls in tests).
pub async fn seeded_auth(
    store: &PgStore,
    subject: &str,
    login: &str,
) -> factory_core::identity::AuthContext {
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.to_owned(),
                email: None,
            },
            &[],
            fixed_now(),
        )
        .await
        .unwrap();
    factory_core::identity::AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: format!("github-user-{subject}"),
        role: factory_core::identity::TenantRole::Owner,
        login: login.to_owned(),
    }
}

pub fn api_state_with_readiness(
    store: Arc<PgStore>,
    allow_local_repos: bool,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
) -> ApiState {
    ApiState::new(api_state_deps(store, allow_local_repos, ready, draining))
}

pub fn api_state_deps(
    store: Arc<PgStore>,
    allow_local_repos: bool,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
) -> ApiStateDeps {
    ApiStateDeps {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: seeded_memory_identity(),
        identity_provider: Some(test_provider()),
        allowlist: test_allowlist(),
        workflow_store: store.clone(),
        repository_store: store.clone(),
        work_item_store: store.clone(),
        intake_rule_store: store.clone(),
        schedule_store: store.clone(),
        webhook_store: store.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: store.clone(),
        trace_store: store.clone(),
        trace_destination_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store,
        mcp_oauth: None,
        llm_enrollments: std::sync::Arc::new(
            factory_core::llm_provider::LlmEnrollmentRegistry::new()
                .register(Arc::new(
                    factory_api::llm_openrouter::OpenRouterEnrollment::new()
                        .expect("build enrollment"),
                ))
                .register(Arc::new(factory_core::llm_bedrock::BedrockEnrollment)),
        ),
        secret_sealer: None,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(ready)),
        config: ApiConfig {
            allow_local_repos,
            ..ApiConfig::default()
        },
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining,
    }
}

/// The `AuthContext` behind a user already seeded by [`api_state_pg`].
pub async fn seeded_auth_for(
    state: &ApiState,
    subject: &str,
    login: &str,
) -> factory_core::identity::AuthContext {
    let token = if subject == "111" {
        ALICE_TOKEN
    } else {
        BOB_TOKEN
    };
    state
        .browser_login()
        .identity_store
        .resolve_session(&hash_session_token(token), fixed_now())
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no session for {login}"))
        .context()
}
