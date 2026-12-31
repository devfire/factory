//! End-to-end tests for `/ui/schedules` and `/ui/runs/new` explicit workflow selection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::services::scheduler_loop::SchedulerLoop;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::dsl_exec::parse_workflow;
use factory_core::error::StoreError;
use factory_core::events::BroadcastEventBus;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::ids::IdempotencyKey;
use factory_core::intake::{
    MisfirePolicy, NewWorkItem, OverlapPolicy, ScheduleSpec, ScheduleStore, WorkItemCreator,
    WorkItemFilter, WorkItemStatus, WorkItemStore, WorkPriority,
};
use factory_core::model::{CreateWorkflowRequest, LimitCeiling};
use factory_core::ports::{Clock, WorkflowStore};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const ALICE_BROWSER: &str = "alice-schedules-browser-token-1234";
const WORKFLOW_YAML: &str =
    "version: \"1\"\nname: nightly-audit\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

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
        secret_sealer: None,
        clock,
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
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

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn schedules_ui_requires_explicit_workflow_and_enqueues_it(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let now = t0();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "42".to_owned(),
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
            token_sha256: hash_session_token(ALICE_BROWSER),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now + chrono::Duration::days(7),
            created_at: now,
        })
        .await
        .unwrap();
    let auth = AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: "github-user-42".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    };

    let connection = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 77,
                account_id: 77,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            now,
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 770,
                owner: "acme".to_owned(),
                name: "service".to_owned(),
                clone_url: "https://github.com/acme/service.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            now,
        )
        .await
        .unwrap();
    let (_, sha) = parse_workflow(WORKFLOW_YAML).unwrap();
    let wf = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("sched-ui-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "nightly-audit".to_owned(),
                description: String::new(),
                workflow_yaml: WORKFLOW_YAML.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();

    let app = build_app(&store, Arc::new(FixedClock(now)));

    // 1. GET /ui/schedules and GET /ui/runs/new render the required workflow picker
    //    and make no mention of any default workflow.
    for path in ["/ui/schedules", "/ui/runs/new"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let html =
            String::from_utf8(to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
        assert!(
            !html.to_ascii_lowercase().contains("default workflow"),
            "{path} still mentions default workflow"
        );
        assert!(
            html.contains(&format!(
                r#"<option value="{}">nightly-audit</option>"#,
                wf.workflow.id
            )),
            "{path} missing workflow option"
        );
        assert!(
            html.contains(r#"name="workflow_id" required"#),
            "{path} workflow select must be required"
        );
    }

    let csrf = fetch_csrf(&app, ALICE_BROWSER).await;

    // 2. POST /ui/schedules without workflow_id is rejected with 422.
    let missing_wf_body = format!(
        "csrf_token={csrf}&repository_id={}&name=nightly&cron_expr=0+3+*+*+*&prompt=Audit&priority=normal&overlap_policy=skip",
        repo.id
    );
    let rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/schedules")
                .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(missing_wf_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. POST /ui/schedules with explicit workflow_id succeeds, renders in table,
    //    and enqueues a work item bound to that workflow when due.
    let valid_body = format!(
        "csrf_token={csrf}&repository_id={}&workflow_id={}&name=nightly&cron_expr=0+3+*+*+*&prompt=Audit&priority=high&overlap_policy=skip",
        repo.id, wf.workflow.id
    );
    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/schedules")
                .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(valid_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::SEE_OTHER);

    let listed = app
        .oneshot(
            Request::builder()
                .uri("/ui/schedules")
                .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = String::from_utf8(
        to_bytes(listed.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("acme/service"), "{html}");
    assert!(
        html.contains(&format!(
            r#"<a class="run-id-link" href="/ui/workflows/{}">nightly-audit</a>"#,
            wf.workflow.id
        )),
        "{html}"
    );

    let due_time = Utc.with_ymd_and_hms(2026, 12, 24, 3, 1, 0).unwrap();
    let scheduler = SchedulerLoop::new(store.clone(), Arc::new(FixedClock(due_time)));
    scheduler.tick(&CancellationToken::new()).await;

    let items = store
        .list_work_items(&auth, &WorkItemFilter::default())
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].workflow_id, wf.workflow.id);
}

/// A tenant with a browser session, a registered repository and a saved
/// workflow, for the list-completeness tests below.
async fn seed_tenant(
    pool: PgPool,
) -> (
    Arc<PgStore>,
    AuthContext,
    factory_core::ids::RepositoryId,
    factory_core::ids::WorkflowId,
) {
    let store = Arc::new(PgStore::new(pool));
    let now = t0();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "42".to_owned(),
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
            token_sha256: hash_session_token(ALICE_BROWSER),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now + chrono::Duration::days(7),
            created_at: now,
        })
        .await
        .unwrap();
    let auth = AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: "github-user-42".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    };
    let connection = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 77,
                account_id: 77,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            now,
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 770,
                owner: "acme".to_owned(),
                name: "service".to_owned(),
                clone_url: "https://github.com/acme/service.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            now,
        )
        .await
        .unwrap();
    let (_, sha) = parse_workflow(WORKFLOW_YAML).unwrap();
    let wf = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("list-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "nightly-audit".to_owned(),
                description: String::new(),
                workflow_yaml: WORKFLOW_YAML.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();
    (store, auth, repo.id, wf.workflow.id)
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn schedules_page_lists_every_schedule_beyond_the_first_page(pool: PgPool) {
    let (store, auth, repository_id, workflow_id) = seed_tenant(pool).await;
    let now = t0();
    // The store caps a tenant at 100 schedules, so seed those through
    // it and bulk-insert the rest directly: the page must still list
    // every row past the first 200, whatever created them.
    for i in 0..100 {
        store
            .create_schedule(
                &auth,
                &ScheduleSpec {
                    repository_id,
                    name: format!("sched-{i:03}"),
                    enabled: true,
                    cron_expr: "0 3 * * *".to_owned(),
                    target_ref: "main".to_owned(),
                    prompt: "Audit".to_owned(),
                    workflow_id,
                    verify_command: vec![],
                    limits: LimitCeiling::default(),
                    priority: WorkPriority::Normal,
                    overlap_policy: OverlapPolicy::Skip,
                    misfire_policy: MisfirePolicy::FireOnce,
                },
                now,
            )
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO schedules (id, tenant_id, repository_id, workflow_id, name, cron_expr, \
         target_ref, prompt, overlap_policy, misfire_policy, created_by_login, next_fire_at, \
         created_at, updated_at) \
         SELECT gen_random_uuid(), $1, $2, $3, 'sql-' || g, '0 3 * * *', 'main', 'Audit', \
         'skip', 'fire_once', 'alice', $4, $4, $4 FROM generate_series(101, 201) g",
    )
    .bind(auth.tenant_id)
    .bind(repository_id.as_uuid())
    .bind(workflow_id.as_uuid())
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let app = build_app(&store, Arc::new(FixedClock(now)));
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ui/schedules")
                .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html =
        String::from_utf8(to_bytes(res.into_body(), 16 << 20).await.unwrap().to_vec()).unwrap();
    for i in 0..100 {
        assert!(
            html.contains(&format!("sched-{i:03}")),
            "schedule sched-{i:03} missing from the page"
        );
    }
    for i in 101..=201 {
        assert!(
            html.contains(&format!("sql-{i}")),
            "schedule sql-{i} missing from the page"
        );
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn backlog_page_lists_every_active_item_beyond_the_first_page(pool: PgPool) {
    let (store, auth, repository_id, workflow_id) = seed_tenant(pool).await;
    let now = t0();
    for i in 0..101 {
        store
            .enqueue_work_item(
                &NewWorkItem {
                    tenant_id: auth.tenant_id,
                    repository_id,
                    rule_id: None,
                    schedule_id: None,
                    source_id: None,
                    source_kind: factory_core::intake::WorkSourceKind::Manual,
                    external_dedup_key: None,
                    external_id: None,
                    external_url: None,
                    external_issue_number: None,
                    trigger_comment_id: None,
                    title: format!("queued-{i:03}"),
                    body: String::new(),
                    prompt: "Do it".to_owned(),
                    target_ref: "main".to_owned(),
                    workflow_id,
                    verify_command: vec![],
                    limits: LimitCeiling::default(),
                    priority: WorkPriority::Normal,
                    initial_status: WorkItemStatus::Queued,
                    triage_required: false,
                    creator: WorkItemCreator::User {
                        user_id: auth.user_id,
                        login: "alice".to_owned(),
                    },
                },
                now,
            )
            .await
            .unwrap();
    }
    let app = build_app(&store, Arc::new(FixedClock(now)));
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ui/work-items")
                .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html =
        String::from_utf8(to_bytes(res.into_body(), 16 << 20).await.unwrap().to_vec()).unwrap();
    for i in 0..101 {
        assert!(
            html.contains(&format!("queued-{i:03}")),
            "work item queued-{i:03} missing from the backlog page"
        );
    }
}
