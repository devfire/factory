#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::ids::{IdempotencyKey, McpServerId, Sha256Hex, WorkerId};
use factory_core::mcp::{
    McpAdminStore, McpAuthMode, McpEndpointUrl, McpServerName, McpTransport, NewMcpServer,
};
use factory_core::model::{
    CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest, RunLimits, RunStatus,
    RunWorkflowSource,
};
use factory_core::ports::{
    Clock, CompleteTaskTransition, LeaseFence, NextRunAction, RunControlStore, RunWorkerStore,
    WorkflowStore,
};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use factory_store_pg::{PgEventBus, PgStore};
use secrecy::SecretString;
use sqlx::PgPool;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap()
    }
}

struct ReadyNow;
#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

const ALICE_BROWSER: &str = "alice-sse-ev-token-1234567890";
const BOB_BROWSER: &str = "bob-sse-ev-token-1234567890";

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

async fn open_sse(
    router: &axum::Router,
    uri: &str,
    raw_token: &str,
) -> impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin + use<> {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, format!("factory_session={raw_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "SSE {uri} must open");
    resp.into_body().into_data_stream()
}

async fn read_until(
    stream: &mut (impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin),
    buf: &mut String,
    needle: &str,
    timeout: Duration,
) {
    let res = tokio::time::timeout(timeout, async {
        while !buf.contains(needle) {
            match stream.next().await {
                Some(Ok(chunk)) => buf.push_str(&String::from_utf8_lossy(&chunk)),
                other => {
                    panic!("stream ended before seeing {needle:?}; got {other:?}; buffer={buf:?}")
                }
            }
        }
    })
    .await;
    assert!(
        res.is_ok(),
        "timed out waiting for {needle:?}; buffer={buf:?}"
    );
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn sse_streams_push_live_updates_via_pg_notify(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let _bob = seed_browser(&store, "222", "bob", BOB_BROWSER).await;

    let cancel = CancellationToken::new();
    let event_bus = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .unwrap();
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
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(event_bus, cancel.clone()),
        draining: Arc::new(AtomicBool::new(false)),
    });
    let router = factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    );

    // Open live streams before any mutations exist.
    let mut alice_runs = open_sse(&router, "/ui/events", ALICE_BROWSER).await;
    let mut alice_runs_buf = String::new();
    read_until(
        &mut alice_runs,
        &mut alice_runs_buf,
        "\"total\":0",
        Duration::from_secs(5),
    )
    .await;

    let mut bob_runs = open_sse(&router, "/ui/events", BOB_BROWSER).await;
    let mut bob_runs_buf = String::new();
    read_until(
        &mut bob_runs,
        &mut bob_runs_buf,
        "\"total\":0",
        Duration::from_secs(5),
    )
    .await;

    let mut alice_wfs = open_sse(&router, "/ui/workflows/events", ALICE_BROWSER).await;
    let mut alice_wfs_buf = String::new();
    read_until(
        &mut alice_wfs,
        &mut alice_wfs_buf,
        "\"total\":0",
        Duration::from_secs(5),
    )
    .await;

    // 1. Creating a saved workflow pushes immediately to alice's workflows stream.
    let yaml =
        "version: \"1\"\nname: live-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let def = factory_dsl::parse_and_validate(yaml).unwrap();
    let sha = Sha256Hex::parse(&factory_dsl::canonical_sha256(&def).unwrap()).unwrap();
    store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("sse-wf-1").unwrap(),
            &CreateWorkflowRequest {
                name: "live-wf".to_owned(),
                description: "event driven".to_owned(),
                workflow_yaml: yaml.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            FixedClock.now(),
        )
        .await
        .unwrap();
    read_until(
        &mut alice_wfs,
        &mut alice_wfs_buf,
        "live-wf",
        Duration::from_secs(5),
    )
    .await;

    // 2. Creating an inline run pushes immediately to alice's runs stream AND
    // updates alice's workflows stream (inline snapshot count 0 -> 1).
    let run = store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("sse-run-1").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "walking-skeleton".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url(
                    "ssh://git@github.com/org/repo.git".to_owned(),
                ),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "0123456789abcdef0123456789abcdef01234567",
                )
                .unwrap(),
                prompt: "live push test".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            FixedClock.now(),
        )
        .await
        .unwrap()
        .into_inner();
    let run_id_str = run.id.as_uuid().to_string();

    read_until(
        &mut alice_runs,
        &mut alice_runs_buf,
        &run_id_str,
        Duration::from_secs(5),
    )
    .await;
    read_until(
        &mut alice_wfs,
        &mut alice_wfs_buf,
        "\"snapshots_total\":1",
        Duration::from_secs(5),
    )
    .await;

    // Bob's stream must stay completely silent for alice's mutations.
    let bob_extra = tokio::time::timeout(Duration::from_millis(150), bob_runs.next()).await;
    assert!(
        bob_extra.is_err(),
        "bob's stream must not wake on alice's mutations"
    );

    // 3. Per-run event stream receives initial events, then immediately pushes
    // worker task completion and terminal `done` event when the run finishes.
    let mut run_stream = open_sse(
        &router,
        &format!("/ui/runs/{}/events", run.id.as_uuid()),
        ALICE_BROWSER,
    )
    .await;
    let mut run_buf = String::new();
    read_until(
        &mut run_stream,
        &mut run_buf,
        "event: change",
        Duration::from_secs(5),
    )
    .await;

    let worker_id = WorkerId::parse("sse-test-worker").unwrap();
    let claimed = store
        .claim_next_task(&worker_id, Duration::from_secs(60), FixedClock.now())
        .await
        .unwrap()
        .expect("initial task must be claimable");
    assert_eq!(claimed.task.run_id, run.id);
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: worker_id,
                    lease_epoch: claimed.task.lease_epoch,
                },
                output_json: serde_json::json!({ "ok": true }),
                output_revision: None,
                artifacts: vec![],
                active_seconds_delta: 1,
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            FixedClock.now(),
        )
        .await
        .unwrap();

    read_until(
        &mut run_stream,
        &mut run_buf,
        "event: done",
        Duration::from_secs(5),
    )
    .await;

    // 4. Graceful shutdown closes all remaining open SSE streams promptly.
    cancel.cancel();
    let ended = tokio::time::timeout(Duration::from_secs(2), async {
        while alice_runs.next().await.is_some() {}
        while alice_wfs.next().await.is_some() {}
        while bob_runs.next().await.is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "cancel must close open SSE streams promptly");
}

/// Counts `change` events seen so far in `buf`.
fn changes(buf: &str) -> usize {
    buf.matches("event: change").count()
}

async fn read_changes(
    stream: &mut (impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin),
    buf: &mut String,
    want: usize,
) {
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        while changes(buf) < want {
            match stream.next().await {
                Some(Ok(chunk)) => buf.push_str(&String::from_utf8_lossy(&chunk)),
                other => {
                    panic!("stream ended before {want} changes; got {other:?}; buffer={buf:?}")
                }
            }
        }
    })
    .await;
    assert!(
        res.is_ok(),
        "timed out waiting for {want} changes; buffer={buf:?}"
    );
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn workflow_page_stream_pushes_on_revision_and_binding(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;

    let cancel = CancellationToken::new();
    let event_bus = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .unwrap();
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
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(event_bus, cancel.clone()),
        draining: Arc::new(AtomicBool::new(false)),
    });
    let router = factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    );

    let yaml_v1 =
        "version: \"1\"\nname: live-page-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let def = factory_dsl::parse_and_validate(yaml_v1).unwrap();
    let sha = Sha256Hex::parse(&factory_dsl::canonical_sha256(&def).unwrap()).unwrap();
    let detail = store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("page-wf-1").unwrap(),
            &CreateWorkflowRequest {
                name: "live-page-wf".to_owned(),
                description: "page stream".to_owned(),
                workflow_yaml: yaml_v1.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            FixedClock.now(),
        )
        .await
        .unwrap()
        .into_inner();
    let workflow_id = detail.workflow.id;

    let mut page = open_sse(
        &router,
        &format!("/ui/workflows/{}/events", workflow_id.as_uuid()),
        ALICE_BROWSER,
    )
    .await;
    let mut buf = String::new();
    // Two initial snapshots: one per merged follow (runs, workflow).
    read_changes(&mut page, &mut buf, 2).await;

    // Publishing r2 must push a change, not wait for a run event.
    let yaml_v2 = yaml_v1;
    let def = factory_dsl::parse_and_validate(yaml_v2).unwrap();
    let sha = Sha256Hex::parse(&factory_dsl::canonical_sha256(&def).unwrap()).unwrap();
    store
        .create_workflow_revision_idempotent(
            &alice,
            workflow_id,
            &IdempotencyKey::parse("page-wf-r2").unwrap(),
            &CreateWorkflowRevisionRequest {
                name: "live-page-wf".to_owned(),
                workflow_yaml: yaml_v2.to_owned(),
                workflow_sha256: sha,
                layout: None,
                expected_revision: Some(1),
            },
            FixedClock.now(),
        )
        .await
        .unwrap();
    read_changes(&mut page, &mut buf, 3).await;

    // Binding an MCP server must push a change too.
    let server = store
        .create_mcp_server(
            &alice,
            &NewMcpServer {
                id: McpServerId::from_uuid(uuid::Uuid::new_v4()),
                name: McpServerName::parse("page-mcp").unwrap(),
                transport: McpTransport::Http,
                endpoint_url: McpEndpointUrl::parse("https://mcp.example.com/mcp").unwrap(),
                auth_mode: McpAuthMode::None,
                oauth_scopes: None,
                oauth_client_profile: None,
            },
            FixedClock.now(),
        )
        .await
        .unwrap();
    store
        .bind_workflow_mcp_server(
            &alice,
            workflow_id.as_uuid(),
            server.id,
            None,
            FixedClock.now(),
        )
        .await
        .unwrap();
    read_changes(&mut page, &mut buf, 4).await;

    cancel.cancel();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn repositories_stream_signals_for_an_entry_beyond_the_first_page(pool: PgPool) {
    // The skills list cannot reach a second page through the store —
    // a tenant holds at most MAX_SNAPSHOT_SKILLS skills — so the same
    // signal-only path is proven with repositories, whose first page
    // is 500 rows. A snapshot comparison of that page sees nothing
    // when an entry sorting after it changes.
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let now = FixedClock.now();

    let connection = store
        .insert_connection(
            &alice,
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
    for i in 0..501 {
        store
            .create_repository(
                &alice,
                &NewRepository {
                    connection_id: connection.id,
                    forge_repository_id: i,
                    owner: "acme".to_owned(),
                    name: format!("repo-{i:03}"),
                    clone_url: format!("https://github.com/acme/repo-{i:03}.git"),
                    settings: RepositorySettings::default(),
                },
                now,
            )
            .await
            .unwrap();
    }

    let cancel = CancellationToken::new();
    let event_bus = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .unwrap();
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
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(event_bus, cancel.clone()),
        draining: Arc::new(AtomicBool::new(false)),
    });
    let router = factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    );

    let mut page = open_sse(&router, "/ui/repositories/events", ALICE_BROWSER).await;
    let mut buf = String::new();
    // Two initial signals: repositories and forge connections.
    read_changes(&mut page, &mut buf, 2).await;

    // `zeta` sorts after every `repo-NNN`, i.e. beyond the first 500.
    store
        .create_repository(
            &alice,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 999,
                owner: "acme".to_owned(),
                name: "zeta".to_owned(),
                clone_url: "https://github.com/acme/zeta.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            now,
        )
        .await
        .unwrap();
    read_changes(&mut page, &mut buf, 3).await;

    cancel.cancel();
}
