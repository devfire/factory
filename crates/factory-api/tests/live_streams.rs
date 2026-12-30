//! The `/v1` snapshot streams end to end: PostgreSQL notifications, a real
//! HTTP server and the typed client.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use common::driver::{Call, world};
use factory_api::client::{
    ClientError, ClientRetryPolicy, FactoryClient, RunStreamMessage, SnapshotStream,
};
use factory_api::client_intake::ListWorkItemsParams;
use factory_api::dto::{
    CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest, ProcessStreamDto,
    RunStatusResponse, WorkItemStatusDto,
};
use factory_api::services::stream::{MAX_SSE_PER_SESSION, StreamHub};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{
    CommitSha, ExternalExecutionId, IdempotencyKey, McpServerId, WorkerId, WorkflowId,
};
use factory_core::intake::{
    DispatchCandidate, DispatchOutcome, EnqueueOutcome, MisfirePolicy, NewWorkItem, OverlapPolicy,
    ScheduleSpec, ScheduleStore, WorkItemCreator, WorkItemStore, WorkPriority, WorkSourceKind,
};
use factory_core::llm_provider::{LlmProviderKind, NewLlmProviderConnection};
use factory_core::mcp::{
    McpAdminStore, McpAuthMode, McpEndpointUrl, McpServerName, McpTransport, NewMcpServer,
};
use factory_core::model::{
    AttemptKind, CostUsd, LimitCeiling, OutputChunk, ProcessStream, RunStatus,
};
use factory_core::ports::SkillStore;
use factory_core::ports::{CompleteTaskTransition, LeaseFence, NextRunAction, RunWorkerStore};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use factory_core::skill::CreateSkillRequest;
use factory_store_pg::PgEventBus;
use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde_json::json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Reads snapshots until one satisfies `wanted`. The deadline is far below any
/// re-read timer, so only a notification can deliver it.
async fn until<T: DeserializeOwned>(
    stream: &mut SnapshotStream<'_, T>,
    wanted: impl Fn(&T) -> bool,
) -> T {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = stream.next().await.unwrap();
            if wanted(&snapshot) {
                return snapshot;
            }
        }
    })
    .await
    .expect("no matching snapshot")
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn snapshot_streams_follow_the_backlog_and_runs(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let streams = StreamHub::new(bus, cancel.clone());
    let w = world(pool.clone(), |state| state.set_streams(streams)).await;
    let store = common::pg_store(pool);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = w.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await });
    let client = FactoryClient::new(&base, SecretString::from(w.admin.clone())).unwrap();
    let outsider = FactoryClient::new(&base, SecretString::from(w.member.clone())).unwrap();

    let mut create = Call::new(axum::http::Method::POST, "/v1/workflows", &w.admin);
    create.body = Some(
        json!({ "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml") })
            .to_string(),
    );
    let (status, workflow) = create.send(&w.router).await;
    assert_eq!(status, 201, "{workflow}");
    let workflow_id: Uuid = workflow["workflow"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Owner,
        login: "admin".to_owned(),
    };
    let connection = factory_core::repository::RepositoryStore::insert_connection(
        store.as_ref(),
        &auth,
        "github.com",
        &VerifiedInstallation {
            installation_id: 900,
            account_id: 900,
            account_login: "org900".to_owned(),
            account_type: ForgeAccountType::Organization,
        },
        common::fixed_now(),
    )
    .await
    .unwrap();
    let repository = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 90_000,
                owner: "org900".to_owned(),
                name: "app".to_owned(),
                clone_url: "https://github.com/org900/app.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            common::fixed_now(),
        )
        .await
        .unwrap();

    let mut backlog = client
        .stream_work_items(&ListWorkItemsParams::default())
        .await
        .unwrap();
    until(&mut backlog, |list| list.work_items.is_empty()).await;
    let mut runs = client.stream_runs(None, None).await.unwrap();
    until(&mut runs, |list| list.runs.is_empty()).await;
    let mut other = outsider
        .stream_work_items(&ListWorkItemsParams::default())
        .await
        .unwrap();
    until(&mut other, |list| list.work_items.is_empty()).await;

    let outcome = store
        .enqueue_work_item(
            &NewWorkItem {
                tenant_id: w.admin_tenant,
                repository_id: repository.id,
                rule_id: None,
                schedule_id: None,
                source_id: None,
                source_kind: WorkSourceKind::Manual,
                external_dedup_key: None,
                external_id: None,
                external_url: None,
                external_issue_number: None,
                trigger_comment_id: None,
                title: "live".to_owned(),
                body: String::new(),
                prompt: "Do it".to_owned(),
                target_ref: "main".to_owned(),
                workflow_id: WorkflowId::from_uuid(workflow_id),
                verify_command: vec!["true".to_owned()],
                limits: LimitCeiling::default(),
                priority: WorkPriority::Normal,
                initial_status: factory_core::intake::WorkItemStatus::Queued,
                triage_required: false,
                creator: WorkItemCreator::User {
                    user_id: w.admin_user,
                    login: "admin".to_owned(),
                },
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let EnqueueOutcome::Enqueued(item) = outcome else {
        panic!("unexpected dedup");
    };
    let item_id = item.id.as_uuid();
    until(&mut backlog, |list| list.work_items.len() == 1).await;

    let mut one = client.stream_work_item(item_id).await.unwrap();
    until(&mut one, |item| item.status == WorkItemStatusDto::Queued).await;
    let refused = outsider.stream_work_item(item_id).await.err().unwrap();
    assert!(
        matches!(&refused, ClientError::Api { status, .. } if status.as_u16() == 404),
        "{refused:?}"
    );

    let dispatched = store
        .dispatch_work_item(
            &DispatchCandidate {
                work_item_id: item.id,
                tenant_id: w.admin_tenant,
                repository_id: repository.id,
                target_ref: "main".to_owned(),
                dispatch_error_count: 0,
            },
            &CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
            common::fixed_now(),
        )
        .await
        .unwrap();
    let DispatchOutcome::Dispatched(run_id) = dispatched else {
        panic!("not dispatched: {dispatched:?}");
    };
    until(&mut one, |item| item.status == WorkItemStatusDto::Running).await;
    until(&mut runs, |list| list.runs.len() == 1).await;

    let worker = WorkerId::parse("live-worker").unwrap();
    let claimed = store
        .claim_next_task(&worker, Duration::from_secs(60), common::fixed_now())
        .await
        .unwrap()
        .unwrap();
    let mut events = client
        .stream_run_events(run_id.as_uuid(), None)
        .await
        .unwrap();
    let attempt = store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: worker.clone(),
                lease_epoch: claimed.task.lease_epoch,
            },
            &ExternalExecutionId::fresh(),
            AttemptKind::Agent,
            common::fixed_now(),
        )
        .await
        .unwrap();
    store
        .record_attempt_spend(
            attempt.id,
            CostUsd::try_from_micros(1_500_000).unwrap(),
            &[],
            common::fixed_now(),
        )
        .await
        .unwrap();
    let mut output = client
        .stream_run_output(run_id.as_uuid(), None)
        .await
        .unwrap();
    store
        .append_attempt_output(
            attempt.id,
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: worker.clone(),
                lease_epoch: claimed.task.lease_epoch,
            },
            &[OutputChunk {
                stream: ProcessStream::Stderr,
                content: "compiling".to_owned(),
            }],
            1024,
        )
        .await
        .unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(5), output.next())
        .await
        .expect("live output while the step runs")
        .unwrap()
        .unwrap();
    assert_eq!(chunk.content, "compiling");
    assert_eq!(chunk.stream, ProcessStreamDto::Stderr);
    assert_eq!(chunk.task_id, claimed.task.id.as_uuid());
    let refused = outsider
        .stream_run_output(run_id.as_uuid(), None)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&refused, ClientError::Api { status, .. } if status.as_u16() == 404),
        "{refused:?}"
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut wanted = vec!["AttemptStarted", "SpendRecorded"];
        while !wanted.is_empty() {
            if let Some(RunStreamMessage::Event(event)) = events.next().await.unwrap() {
                wanted.retain(|kind| *kind != event.event_type);
            }
        }
    })
    .await
    .expect("attempt and spend events");
    until(&mut runs, |list| list.runs[0].cost_micros_usd == 1_500_000).await;

    // The work item changes inside the database here, with no application code
    // that could announce it.
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id,
                    task_id: claimed.task.id,
                    lease_owner: worker,
                    lease_epoch: claimed.task.lease_epoch,
                },
                output_json: json!({ "ok": true }),
                output_revision: None,
                artifacts: vec![],
                active_seconds_delta: 1,
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    until(&mut one, |item| item.status == WorkItemStatusDto::Succeeded).await;
    until(&mut runs, |list| {
        matches!(list.runs[0].status, RunStatusResponse::Succeeded)
    })
    .await;
    until(&mut backlog, |list| {
        list.work_items[0].status == WorkItemStatusDto::Succeeded
    })
    .await;

    // The finished run closes its output stream.
    let end = tokio::time::timeout(Duration::from_secs(5), output.next())
        .await
        .expect("output stream end")
        .unwrap();
    assert_eq!(end, None);

    let unknown = client
        .stream_runs(Some(Uuid::new_v4()), None)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&unknown, ClientError::Api { status, .. } if status.as_u16() == 404),
        "{unknown:?}"
    );

    // Another tenant saw none of it.
    let leaked = tokio::time::timeout(Duration::from_millis(300), other.next()).await;
    assert!(leaked.is_err(), "{leaked:?}");
    cancel.cancel();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn resource_lists_follow_writes(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let streams = StreamHub::new(bus, cancel.clone());
    let w = world(pool.clone(), |state| state.set_streams(streams)).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = w.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await });
    let client = FactoryClient::new(&base, SecretString::from(w.admin.clone())).unwrap();

    let store = common::pg_store(pool.clone());
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Owner,
        login: "admin".to_owned(),
    };

    let mut workflows = client.stream_workflows(None, None).await.unwrap();
    until(&mut workflows, |list| list.workflows.is_empty()).await;
    let mut schedules = client.stream_schedules(None, None).await.unwrap();
    until(&mut schedules, |list| list.schedules.is_empty()).await;
    let mut repositories = client.stream_repositories(None).await.unwrap();
    until(&mut repositories, |list| list.repositories.is_empty()).await;
    let mut forge = client.stream_forge_connections().await.unwrap();
    until(&mut forge, |list| list.connections.is_empty()).await;
    let mut llm = client.stream_llm_providers().await.unwrap();
    until(&mut llm, |list| list.llm_providers.is_empty()).await;
    let mut mcp = client.stream_mcp_servers().await.unwrap();
    until(&mut mcp, |list| list.mcp_servers.is_empty()).await;
    let mut skills = client.stream_skills().await.unwrap();
    until(&mut skills, |list| list.skills.is_empty()).await;

    // One real write per resource, each followed by its own stream event.
    // Previously the last five streams were opened and dropped unchecked.
    let mut create = Call::new(axum::http::Method::POST, "/v1/workflows", &w.admin);
    create.body = Some(
        json!({ "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml") })
            .to_string(),
    );
    let (status, workflow) = create.send(&w.router).await;
    assert_eq!(status, 201, "{workflow}");
    let workflow_id: Uuid = workflow["workflow"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    until(&mut workflows, |list| list.workflows.len() == 1).await;

    let connection = factory_core::repository::RepositoryStore::insert_connection(
        store.as_ref(),
        &auth,
        "github.com",
        &VerifiedInstallation {
            installation_id: 910,
            account_id: 910,
            account_login: "org910".to_owned(),
            account_type: ForgeAccountType::Organization,
        },
        common::fixed_now(),
    )
    .await
    .unwrap();
    until(&mut forge, |list| list.connections.len() == 1).await;

    let repository = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 91_000,
                owner: "org910".to_owned(),
                name: "app".to_owned(),
                clone_url: "https://github.com/org910/app.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    until(&mut repositories, |list| list.repositories.len() == 1).await;

    store
        .create_schedule(
            &auth,
            &ScheduleSpec {
                repository_id: repository.id,
                name: "nightly".to_owned(),
                enabled: true,
                cron_expr: "0 3 * * *".to_owned(),
                target_ref: "main".to_owned(),
                prompt: "Do it".to_owned(),
                workflow_id: WorkflowId::from_uuid(workflow_id),
                verify_command: vec!["true".to_owned()],
                limits: LimitCeiling::default(),
                priority: WorkPriority::Normal,
                overlap_policy: OverlapPolicy::Skip,
                misfire_policy: MisfirePolicy::FireOnce,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    until(&mut schedules, |list| list.schedules.len() == 1).await;

    factory_core::llm_provider::LlmProviderStore::insert_connection(
        store.as_ref(),
        &auth,
        &NewLlmProviderConnection {
            id: Uuid::new_v4(),
            kind: LlmProviderKind::openrouter(),
            display_name: "OpenRouter".to_owned(),
            key_label: Some("factory-live".to_owned()),
            account_label: None,
            config_json: serde_json::json!({}),
            secret_encrypted: Some(b"ciphertext".to_vec()),
            key_id: Some("v1".to_owned()),
            provider_expires_at: None,
        },
        common::fixed_now(),
    )
    .await
    .unwrap();
    until(&mut llm, |list| list.llm_providers.len() == 1).await;

    store
        .create_mcp_server(
            &auth,
            &NewMcpServer {
                id: McpServerId::new(),
                name: McpServerName::parse("github").unwrap(),
                transport: McpTransport::Http,
                endpoint_url: McpEndpointUrl::parse("https://example.com/mcp").unwrap(),
                auth_mode: McpAuthMode::None,
                oauth_scopes: None,
                oauth_client_profile: None,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    until(&mut mcp, |list| list.mcp_servers.len() == 1).await;

    store
        .create_skill(
            &auth,
            &CreateSkillRequest {
                markdown: "---\nname: live-skill\ndescription: Live\n---\n# live-skill\n\nBody.\n"
                    .to_owned(),
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    until(&mut skills, |list| list.skills.len() == 1).await;
    cancel.cancel();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn workflow_stream_follows_revision_and_refuses_unknown(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let streams = StreamHub::new(bus, cancel.clone());
    let w = world(pool.clone(), |state| state.set_streams(streams)).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = w.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await });
    let client = FactoryClient::new(&base, SecretString::from(w.admin.clone())).unwrap();

    let created = client
        .create_workflow(
            &IdempotencyKey::parse("stream-wf-1").unwrap(),
            &CreateWorkflowApiRequest {
                workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
                description: "streamed".to_owned(),
                layout: None,
            },
        )
        .await
        .unwrap();
    let workflow_id = created.workflow.id;

    let mut page = client.stream_workflow(workflow_id).await.unwrap();
    until(&mut page, |snap| snap.detail.revision.revision == 1).await;
    client
        .create_workflow_revision(
            workflow_id,
            &IdempotencyKey::parse("stream-wf-r2").unwrap(),
            &CreateWorkflowRevisionApiRequest {
                workflow_yaml: "version: \"1\"\nname: walking-skeleton\nstart_at: DraftPlan\nstates:\n  DraftPlan:\n    type: succeed\n"
                    .to_owned(),
                layout: None,
                expected_revision: Some(1),
            },
        )
        .await
        .unwrap();
    until(&mut page, |snap| snap.detail.revision.revision == 2).await;

    let get = Call::new(
        axum::http::Method::GET,
        format!("/v1/workflows/{}/events/stream", Uuid::new_v4()),
        &w.admin,
    );
    let (status, body) = get.send(&w.router).await;
    assert_eq!(status, 404, "{body}");
    cancel.cancel();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn streams_refuse_bad_parameters_and_exhausted_quotas(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let streams = StreamHub::new(bus, cancel.clone());
    let w = world(pool, |state| state.set_streams(streams)).await;
    let get = |uri: &str| Call::new(axum::http::Method::GET, uri, &w.admin);

    for path in [
        "/v1/workflows/events/stream?limit=0",
        "/v1/workflows/events/stream?limit=201",
        "/v1/schedules/events/stream?limit=0",
        "/v1/repositories/events/stream?limit=501",
    ] {
        let (status, body) = get(path).send(&w.router).await;
        assert_eq!(status, 422, "{path}: {body}");
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = w.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await });
    let client = FactoryClient::new(&base, SecretString::from(w.admin.clone())).unwrap();
    let mut held = Vec::new();
    for _ in 0..MAX_SSE_PER_SESSION {
        held.push(client.stream_skills().await.unwrap());
    }
    for path in [
        "/v1/workflows/events/stream",
        "/v1/schedules/events/stream",
        "/v1/repositories/events/stream",
        "/v1/forge/connections/events/stream",
        "/v1/llm-providers/events/stream",
        "/v1/mcp-servers/events/stream",
        "/v1/skills/events/stream",
    ] {
        let (status, body) = get(path).send(&w.router).await;
        assert_eq!(status, 503, "{path}: {body}");
    }
    cancel.cancel();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn idle_stream_survives_past_per_attempt_timeout(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let streams = StreamHub::new(bus, cancel.clone());
    let w = world(pool, |state| state.set_streams(streams)).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = w.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await });

    let policy = ClientRetryPolicy {
        per_attempt_timeout: Duration::from_secs(1),
        ..ClientRetryPolicy::default()
    };
    let client =
        FactoryClient::with_policy(&base, SecretString::from(w.admin.clone()), policy).unwrap();

    let mut runs = client.stream_runs(None, None).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), runs.next())
        .await
        .expect("initial snapshot")
        .unwrap();
    assert!(first.runs.is_empty());

    // Stay open well past `per_attempt_timeout`: the stream must not be cut
    // and reconnected (which would deliver the unchanged snapshot again).
    let second = tokio::time::timeout(Duration::from_secs(3), runs.next()).await;
    assert!(
        second.is_err(),
        "idle stream should not reconnect and re-deliver snapshot: {second:?}"
    );
    cancel.cancel();
}
