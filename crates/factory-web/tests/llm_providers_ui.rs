#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `GET /ui/llm-providers` + disconnect/enabled form posts: tenant-scoped
//! listing, CSRF guard, admin toggle/disconnect over the same store port
//! as `/v1/llm-providers`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::llm_openrouter::OpenRouterEnrollment;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::llm_provider::{
    LlmEnrollmentRegistry, LlmProviderKind, LlmProviderStore, NewLlmProviderConnection,
};
use factory_core::ports::Clock;
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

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

const ALICE_BROWSER: &str = "providers-alice-browser-token-123";
const BOB_BROWSER: &str = "providers-bob-browser-token-1234";
const DISPLAY_NAME: &str = "Alice Router";

async fn seed_browser(store: &PgStore, subject: &str, login: &str, raw: &str) -> AuthContext {
    let now = FixedClock.now();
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
            token_sha256: hash_session_token(raw),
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
        tenant_slug: format!("github-user-{subject}"),
        role: TenantRole::Owner,
        login: login.to_owned(),
    }
}

fn csrf_for(raw: &str) -> String {
    factory_web::auth::csrf_token_for(hash_session_token(raw).as_str())
}

async fn get_page(router: &axum::Router, raw: &str) -> (StatusCode, String) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/llm-providers")
                .header(header::COOKIE, format!("factory_session={raw}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn post_form(
    router: &axum::Router,
    raw: &str,
    uri: &str,
    body: &str,
) -> (StatusCode, String) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::COOKIE, format!("factory_session={raw}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (status, location)
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn llm_providers_page_list_toggle_disconnect_and_isolation(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let _bob = seed_browser(&store, "222", "bob", BOB_BROWSER).await;

    let conn_id = Uuid::new_v4();
    store
        .insert_connection(
            &alice,
            &NewLlmProviderConnection {
                id: conn_id,
                kind: LlmProviderKind::openrouter(),
                display_name: DISPLAY_NAME.to_owned(),
                key_label: Some("factory-test".to_owned()),
                account_label: None,
                config_json: serde_json::json!({}),
                secret_encrypted: Some(b"ciphertext-bytes".to_vec()),
                key_id: Some("v1".to_owned()),
                provider_expires_at: None,
            },
            FixedClock.now(),
        )
        .await
        .unwrap();

    let enrollments = Arc::new(LlmEnrollmentRegistry::new().register(Arc::new(
        OpenRouterEnrollment::new().expect("build enrollment"),
    )));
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
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: store.clone(),
        trace_store: store.clone(),
        trace_destination_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store.clone(),
        mcp_oauth: None,
        llm_enrollments: enrollments,
        secret_sealer: None,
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

    // Alice (owner) sees her connection and the connect/relogin/disconnect forms.
    let (status, body) = get_page(&router, ALICE_BROWSER).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(DISPLAY_NAME), "page lists the connection");
    assert!(
        body.contains("/auth/llm/openrouter/connect"),
        "connect form"
    );
    assert!(
        body.contains(&format!("/auth/llm/connections/{conn_id}/relogin")),
        "relogin form"
    );
    assert!(
        body.contains(&format!("/ui/llm-providers/{conn_id}/disconnect")),
        "disconnect form"
    );

    // Bob (different tenant) sees the empty page, never alice's row.
    let (status, body) = get_page(&router, BOB_BROWSER).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body.contains(DISPLAY_NAME),
        "cross-tenant row must not leak"
    );
    assert!(body.contains("No LLM provider connections yet"));

    // Bad CSRF on disconnect is refused and deletes nothing.
    let (status, _) = post_form(
        &router,
        ALICE_BROWSER,
        &format!("/ui/llm-providers/{conn_id}/disconnect"),
        "csrf_token=wrong",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(store.list_connections(&alice).await.unwrap().len(), 1);

    // Malformed enabled value is unprocessable.
    let (status, _) = post_form(
        &router,
        ALICE_BROWSER,
        &format!("/ui/llm-providers/{conn_id}/enabled"),
        &format!("csrf_token={}&enabled=maybe", csrf_for(ALICE_BROWSER)),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Disable via the form, then confirm through the store port.
    let (status, location) = post_form(
        &router,
        ALICE_BROWSER,
        &format!("/ui/llm-providers/{conn_id}/enabled"),
        &format!("csrf_token={}&enabled=false", csrf_for(ALICE_BROWSER)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/ui/llm-providers");
    let conn = store
        .get_connection(&alice, conn_id)
        .await
        .unwrap()
        .expect("connection still present after toggle");
    assert!(!conn.enabled);

    // Disconnect deletes the row.
    let (status, location) = post_form(
        &router,
        ALICE_BROWSER,
        &format!("/ui/llm-providers/{conn_id}/disconnect"),
        &format!("csrf_token={}", csrf_for(ALICE_BROWSER)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location,
        "/ui/llm-providers?disconnected=1&key_label=factory-test"
    );
    assert_eq!(store.list_connections(&alice).await.unwrap(), Vec::new());
}
