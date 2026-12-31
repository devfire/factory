//! `/ui/trace-destinations`: the same service and roles as the API.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::events::BroadcastEventBus;
use factory_core::identity::{ExternalIdentity, IdentityStore, NewSession, SessionKind};
use factory_core::llm_crypto::{SecretEncryption, generate_keypair};
use factory_core::ports::Clock;
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const BROWSER: &str = "alice-traces-browser-token-123456";

struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct ReadyNow;

#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 24, 2, 0, 0).unwrap()
}

fn build_app(store: &Arc<PgStore>, clock: Arc<dyn Clock>) -> axum::Router {
    let event_bus = Arc::new(BroadcastEventBus::new(16));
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
        llm_enrollments: Arc::new(factory_core::llm_provider::LlmEnrollmentRegistry::new()),
        secret_sealer: Some(SecretEncryption::from_base64("v1", &generate_keypair().0).unwrap()),
        clock,
        readiness: Arc::new(ReadyNow),
        config: ApiConfig {
            oidc_issuer: Some("https://factory.example.com".to_owned()),
            ..ApiConfig::default()
        },
        streams: factory_api::services::stream::StreamHub::new(event_bus, CancellationToken::new()),
        draining: Arc::new(AtomicBool::new(false)),
    });
    factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    )
}

async fn fetch_csrf(app: &axum::Router, session: &str) -> String {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/csrf")
                .header(header::COOKIE, format!("factory_session={session}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = to_bytes(res.into_body(), 4096).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    json["csrf_token"].as_str().unwrap().to_owned()
}

async fn send(app: &axum::Router, uri: &str, form: Option<String>) -> (StatusCode, String) {
    let mut request = Request::builder()
        .uri(uri)
        .header(header::COOKIE, format!("factory_session={BROWSER}"));
    if form.is_some() {
        request = request
            .method("POST")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(form.map_or_else(Body::empty, Body::from))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn an_admin_adds_pauses_and_removes_a_destination(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "42".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[],
            t0(),
        )
        .await
        .unwrap();
    store
        .create_session(&NewSession {
            token_sha256: hash_session_token(BROWSER),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: t0() + chrono::Duration::days(7),
            created_at: t0(),
        })
        .await
        .unwrap();
    let app = build_app(&store, Arc::new(FixedClock(t0())));
    let csrf = fetch_csrf(&app, BROWSER).await;
    let page = "/ui/trace-destinations";
    let new = "name=collector&endpoint=https%3A%2F%2Fotel.example.com";

    let (status, _) = send(&app, page, Some(format!("csrf_token=wrong&{new}"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(&app, page, Some(format!("csrf_token={csrf}&{new}"))).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");

    let (status, body) = send(&app, page, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-live=\"/ui/trace-destinations/events\""));
    assert!(body.contains("metadata only"));
    assert!(body.contains("urn:factory:trace-destination:"));
    let id = body
        .split("/ui/trace-destinations/")
        .filter_map(|rest| rest.split_once("/update"))
        .map(|(id, _)| id.to_owned())
        .next()
        .expect("a destination row");

    let (status, _) = send(
        &app,
        &format!("{page}/{id}/update"),
        Some(format!("csrf_token={csrf}&enabled=false")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, body) = send(&app, page, None).await;
    assert!(body.contains("disabled"));

    // Replacing the authentication shows header names, never a value.
    let (status, body) = send(
        &app,
        &format!("{page}/{id}/update"),
        Some(format!(
            "csrf_token={csrf}&auth_type=basic&username=pk-public&password=sk-secret\
             &headers=x-langfuse-ingestion-version%3A+4"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let (_, body) = send(&app, page, None).await;
    assert!(body.contains("stored: x-langfuse-ingestion-version, authorization"));
    assert!(!body.contains("sk-secret") && !body.contains("pk-public"));
    assert!(!body.contains("urn:factory:trace-destination:"));

    let keyed = "name=keyed&endpoint=https%3A%2F%2Fapi.example.com\
                 &auth_type=headers&username=&password=&headers=x-api-key%3A+hidden-key";
    let (status, body) = send(&app, page, Some(format!("csrf_token={csrf}&{keyed}"))).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let (_, body) = send(&app, page, None).await;
    assert!(body.contains("stored: x-api-key"));
    assert!(!body.contains("hidden-key"));

    let (status, _) = send(
        &app,
        &format!("{page}/{id}/delete"),
        Some(format!("csrf_token={csrf}")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, body) = send(&app, page, None).await;
    assert!(!body.contains(&id));
}
