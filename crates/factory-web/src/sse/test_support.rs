use std::convert::Infallible;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::response::IntoResponse;
use axum::response::sse::{Event, Sse};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::hash_session_token;
use factory_api::services::run_stream::RunStreamItem;
use factory_api::services::runs::RunService;
use factory_api::services::stream::{SessionRef, StreamHub, StreamLoop, StreamScope};
use factory_core::error::RunStoreError;
use factory_core::events::BroadcastEventBus;
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::identity_memory::InMemoryIdentityStore;
use factory_core::ids::{ApprovalId, IdempotencyKey, RunId, Sha256Hex, WorkflowId};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, CostUsd, CreateRunRequest, CreateWorkflowRequest,
    CreateWorkflowRevisionRequest, IdempotentOutcome, RunEvent, RunLimits, RunStatus, RunSummary,
    TaskAttempt, UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail, WorkflowRevision,
    WorkflowRevisionSummary, WorkflowRun, WorkflowTask,
};
use factory_core::ports::{Clock, RunControlStore, RunQueryStore, WorkflowStore};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::run_events::frame;

/// Session token every test stream is opened with.
pub(crate) const TEST_SESSION_TOKEN: &str = "test-session-token";

pub(crate) struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap()
    }
}

pub(crate) struct FakeState {
    pub(crate) runs: Vec<WorkflowRun>,
    pub(crate) events: Vec<RunEvent>,
    pub(crate) workflows: Vec<Workflow>,
    pub(crate) fail_get_run_times: usize,
    pub(crate) finish_during_first_list_events: Option<(RunId, RunEvent)>,
}

pub(crate) struct FakeStore {
    pub(crate) identity: InMemoryIdentityStore,
    pub(crate) state: Mutex<FakeState>,
    pub(crate) list_runs_calls: AtomicUsize,
    pub(crate) list_workflows_calls: AtomicUsize,
    pub(crate) count_snapshot_shas_calls: AtomicUsize,
}

impl FakeStore {
    pub(crate) fn new(runs: Vec<WorkflowRun>, events: Vec<RunEvent>) -> Self {
        Self {
            identity: InMemoryIdentityStore::new(),
            state: Mutex::new(FakeState {
                runs,
                events,
                workflows: vec![],
                fail_get_run_times: 0,
                finish_during_first_list_events: None,
            }),
            list_runs_calls: AtomicUsize::new(0),
            list_workflows_calls: AtomicUsize::new(0),
            count_snapshot_shas_calls: AtomicUsize::new(0),
        }
    }
}

/// Streams only read.
#[async_trait]
impl RunControlStore for FakeStore {
    async fn create_run_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: &CreateRunRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, RunStoreError> {
        unimplemented!()
    }

    async fn decide_approval_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: RunId,
        _: ApprovalId,
        _: &ApprovalDecision,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, RunStoreError> {
        unimplemented!()
    }

    async fn cancel_run_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: RunId,
        _: DateTime<Utc>,
    ) -> Result<factory_core::ports::CancelRunOutcome, RunStoreError> {
        unimplemented!()
    }
}

#[async_trait]
impl RunQueryStore for FakeStore {
    async fn approval_decision_access(
        &self,
        _auth: &AuthContext,
        _run_id: RunId,
    ) -> Result<factory_core::ports::ApprovalDecisionAccess, RunStoreError> {
        Ok(factory_core::ports::ApprovalDecisionAccess::MayDecide)
    }

    async fn get_run(
        &self,
        _auth: &AuthContext,
        run_id: RunId,
    ) -> Result<WorkflowRun, RunStoreError> {
        let mut state = self.state.lock().unwrap();
        if state.fail_get_run_times > 0 {
            state.fail_get_run_times -= 1;
            return Err(RunStoreError::Backend {
                message: "transient db error".to_owned(),
                source: None,
            });
        }
        state
            .runs
            .iter()
            .find(|r| r.id == run_id)
            .cloned()
            .ok_or(RunStoreError::RunNotFound(run_id))
    }

    async fn list_runs(
        &self,
        _auth: &AuthContext,
        limit: u32,
        _after: Option<factory_core::ports::RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        self.list_runs_calls.fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(state.runs.iter().take(limit).cloned().collect())
    }

    async fn list_workflow_runs(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
        _: Option<factory_core::ports::RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        unimplemented!()
    }

    async fn list_runs_by_workflow_sha(
        &self,
        _: &AuthContext,
        _: &Sha256Hex,
        _: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        unimplemented!()
    }

    async fn list_inline_snapshots(
        &self,
        _auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<factory_core::model::InlineWorkflowSnapshot>, RunStoreError> {
        self.count_snapshot_shas_calls
            .fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        let mut by_sha: std::collections::HashMap<
            String,
            factory_core::model::InlineWorkflowSnapshot,
        > = std::collections::HashMap::new();
        for run in state.runs.iter().filter(|r| r.workflow_id.is_none()) {
            if let Some(snapshot) = by_sha.get_mut(run.workflow_sha256.as_str()) {
                snapshot.runs_count += 1;
                if run.created_at > snapshot.latest_run_at {
                    snapshot.latest_run_at = run.created_at;
                    snapshot.workflow_name = run.workflow_name.clone();
                }
                continue;
            }
            by_sha.insert(
                run.workflow_sha256.as_str().to_owned(),
                factory_core::model::InlineWorkflowSnapshot {
                    workflow_sha256: run.workflow_sha256.clone(),
                    workflow_name: run.workflow_name.clone(),
                    runs_count: 1,
                    latest_run_at: run.created_at,
                },
            );
        }
        let mut snapshots: Vec<_> = by_sha.into_values().collect();
        snapshots.sort_by_key(|a| std::cmp::Reverse(a.latest_run_at));
        snapshots.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(snapshots)
    }

    async fn list_tasks(
        &self,
        _: &AuthContext,
        _: RunId,
    ) -> Result<Vec<WorkflowTask>, RunStoreError> {
        unimplemented!()
    }

    async fn list_attempts(
        &self,
        _: &AuthContext,
        _: RunId,
    ) -> Result<Vec<TaskAttempt>, RunStoreError> {
        Ok(Vec::new())
    }

    async fn get_latest_approval(
        &self,
        _: &AuthContext,
        _: RunId,
    ) -> Result<Option<ApprovalRequest>, RunStoreError> {
        unimplemented!()
    }

    async fn list_events(
        &self,
        _auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
        let mut state = self.state.lock().unwrap();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let batch: Vec<RunEvent> = state
            .events
            .iter()
            .filter(|e| e.run_id == run_id && e.seq > after_seq)
            .take(limit)
            .cloned()
            .collect();
        if let Some((target_id, final_ev)) = state.finish_during_first_list_events.take()
            && target_id == run_id
        {
            state.events.push(final_ev);
            if let Some(run) = state.runs.iter_mut().find(|r| r.id == run_id) {
                run.status = RunStatus::Succeeded;
            }
        }
        Ok(batch)
    }

    async fn list_recent_events(
        &self,
        _: &AuthContext,
        _: RunId,
        _: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
        unimplemented!()
    }

    async fn list_task_output(
        &self,
        _: &AuthContext,
        _: RunId,
        _: i64,
        _: u32,
    ) -> Result<Vec<factory_core::model::LiveOutputChunk>, RunStoreError> {
        // This fake records no live output; stated explicitly now that
        // the port method is required.
        Ok(Vec::new())
    }
}

#[async_trait]
impl WorkflowStore for FakeStore {
    async fn create_workflow_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: &CreateWorkflowRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowDetail>, RunStoreError> {
        unimplemented!()
    }
    async fn create_workflow_revision_idempotent(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: &IdempotencyKey,
        _: &CreateWorkflowRevisionRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, RunStoreError> {
        unimplemented!()
    }
    async fn update_workflow_metadata(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: &UpdateWorkflowMetadataRequest,
        _: DateTime<Utc>,
    ) -> Result<Workflow, RunStoreError> {
        unimplemented!()
    }
    async fn archive_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        unimplemented!()
    }
    async fn get_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
    ) -> Result<WorkflowDetail, RunStoreError> {
        unimplemented!()
    }
    async fn list_workflows(
        &self,
        _auth: &AuthContext,
        _name: Option<&str>,
        limit: u32,
        after: Option<factory_core::ports::WorkflowListCursor>,
    ) -> Result<Vec<Workflow>, RunStoreError> {
        self.list_workflows_calls.fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut workflows: Vec<Workflow> = state
            .workflows
            .iter()
            .filter(|w| {
                after.is_none_or(|c| {
                    (w.created_at, std::cmp::Reverse(w.id))
                        < (c.created_at, std::cmp::Reverse(c.id))
                })
            })
            .cloned()
            .collect();
        workflows.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        workflows.truncate(limit);
        Ok(workflows)
    }
    async fn list_workflow_revisions(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
        _: Option<u32>,
    ) -> Result<Vec<WorkflowRevisionSummary>, RunStoreError> {
        unimplemented!()
    }
    async fn get_workflow_revision(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<WorkflowRevision, RunStoreError> {
        unimplemented!()
    }
    async fn list_runs_for_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        unimplemented!()
    }
}

pub(crate) fn make_run(tenant_id: Uuid, id: RunId, status: RunStatus) -> WorkflowRun {
    let now = FixedClock.now();
    WorkflowRun {
        id,
        tenant_id,
        workflow_id: None,
        workflow_revision: None,
        workflow_name: "test-wf".to_owned(),
        workflow_yaml: "version: \"1\"".to_owned(),
        workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        repo_url: "https://example.com/repo.git".to_owned(),
        repository_id: None,
        environment: std::collections::BTreeMap::new(),
        requested_by: "alice".to_owned(),
        work_item_id: None,
        origin: None,
        change_request_url: None,
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "0123456789abcdef0123456789abcdef01234567",
        )
        .unwrap(),
        prompt: "test".to_owned(),
        verify_command: vec![],
        status,
        limits: RunLimits::default(),
        transitions_count: 0,
        active_seconds: 0,
        cost_usd: CostUsd::ZERO,
        created_at: now,
        updated_at: now,
        wall_clock_deadline_at: now + chrono::Duration::hours(1),
    }
}

pub(crate) fn make_event(run_id: RunId, seq: i64, event_type: &str) -> RunEvent {
    RunEvent {
        seq,
        run_id,
        task_id: None,
        event_type: factory_core::model::RunEventKind::parse(event_type).unwrap(),
        payload_json: serde_json::json!({ "seq": seq }),
        created_at: FixedClock.now(),
    }
}

type Body = axum::body::BodyDataStream;

async fn stream_scope(
    store: &FakeStore,
    run_id: Option<RunId>,
    min_read_gap: Duration,
) -> (Arc<dyn IdentityStore>, StreamScope) {
    let identity_store = Arc::new(store.identity.clone());
    let now = FixedClock.now();
    let outcome = identity_store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "u1".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();
    let token_sha256 = hash_session_token(TEST_SESSION_TOKEN);
    identity_store
        .create_session(&NewSession {
            token_sha256: token_sha256.clone(),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now + chrono::Duration::days(1),
            created_at: now,
        })
        .await
        .unwrap();
    let scope = StreamScope {
        auth: AuthContext {
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            tenant_slug: "alice".to_owned(),
            role: TenantRole::Owner,
            login: "alice".to_owned(),
        },
        session: SessionRef(token_sha256),
        run_id,
        min_read_gap,
    };
    (identity_store, scope)
}

fn stream_loop<T: Send>(
    store: Arc<FakeStore>,
    bus: &BroadcastEventBus,
    cancel: CancellationToken,
    identity_store: Arc<dyn IdentityStore>,
    scope: StreamScope,
) -> (StreamLoop<T>, ReceiverStream<T>) {
    StreamLoop::new(
        &StreamHub::new(Arc::new(bus.clone()), cancel),
        identity_store,
        RunService::new(store.clone(), store, Arc::new(FixedClock)),
        Arc::new(FixedClock),
        scope,
    )
}

/// A run-events loop whose body is framed as the browser receives it.
pub(crate) async fn build_run_loop(
    store: Arc<FakeStore>,
    bus: &BroadcastEventBus,
    cancel: CancellationToken,
    run_id: RunId,
    min_read_gap: Duration,
) -> (StreamLoop<RunStreamItem>, Body, AuthContext) {
    let (identity_store, scope) = stream_scope(&store, Some(run_id), min_read_gap).await;
    let auth = scope.auth.clone();
    let (sse, items) = stream_loop(store, bus, cancel, identity_store, scope);
    let events = items.filter_map(move |item| frame(run_id, item).map(Ok::<_, Infallible>));
    let body = Sse::new(events)
        .into_response()
        .into_body()
        .into_data_stream();
    (sse, body, auth)
}

/// A list-stream loop.
pub(crate) async fn build_list_loop(
    store: Arc<FakeStore>,
    bus: &BroadcastEventBus,
    cancel: CancellationToken,
    run_id: Option<RunId>,
    min_read_gap: Duration,
) -> (StreamLoop<Result<Event, Infallible>>, Body, AuthContext) {
    let (identity_store, scope) = stream_scope(&store, run_id, min_read_gap).await;
    let auth = scope.auth.clone();
    let (sse, items) = stream_loop(store, bus, cancel, identity_store, scope);
    let body = Sse::new(items)
        .into_response()
        .into_body()
        .into_data_stream();
    (sse, body, auth)
}

pub(crate) async fn drain_stream_to_string(
    mut stream: impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin,
) -> String {
    let mut out = String::new();
    while let Some(chunk) = stream.next().await {
        out.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
    }
    out
}
