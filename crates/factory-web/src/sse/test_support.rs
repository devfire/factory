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
use factory_core::error::StoreError;
use factory_core::events::{BroadcastEventBus, EventBus};
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::identity_memory::InMemoryIdentityStore;
use factory_core::ids::{
    AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RevisionId, RunId, Sha256Hex,
    TaskId, WorkerId, WorkflowId,
};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd,
    CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome,
    RunEvent, RunLimits, RunStatus, TaskAttempt, UpdateWorkflowMetadataRequest, Workflow,
    WorkflowDetail, WorkflowRevision, WorkflowRevisionSummary, WorkflowRun, WorkflowTask,
    WorkspaceRevision,
};
use factory_core::ports::{
    Clock, CompleteTaskTransition, FailTaskTransition, RunStore, ScheduleRetryTransition,
    SweepReport, WorkflowStore,
};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::stream_loop::{SSE_CHANNEL_CAPACITY, SSE_ERROR_BACKOFF_INITIAL, SseLoop};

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
    pub(crate) state: Mutex<FakeState>,
    pub(crate) list_runs_calls: AtomicUsize,
    pub(crate) list_workflows_calls: AtomicUsize,
    pub(crate) count_snapshot_shas_calls: AtomicUsize,
}

impl FakeStore {
    pub(crate) fn new(runs: Vec<WorkflowRun>, events: Vec<RunEvent>) -> Self {
        Self {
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

#[async_trait]
impl RunStore for FakeStore {
    async fn create_run_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: &CreateRunRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        unimplemented!()
    }
    async fn claim_next_task(
        &self,
        _: &WorkerId,
        _: Duration,
        _: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        unimplemented!()
    }
    async fn renew_lease(
        &self,
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        _: Duration,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn record_attempt_started(
        &self,
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        _: &ExternalExecutionId,
        _: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        unimplemented!()
    }
    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }

    async fn record_attempt_finished(
        &self,
        _: AttemptId,
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        _: AttemptStatus,
        _: Option<i32>,
        _: Option<AttemptErrorKind>,
        _: Option<Uuid>,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn complete_task_fenced(
        &self,
        _: CompleteTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn fail_task_fenced(
        &self,
        _: FailTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn schedule_retry_fenced(
        &self,
        _: ScheduleRetryTransition,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn sweep_maintenance(&self, _: DateTime<Utc>, _: u32) -> Result<SweepReport, StoreError> {
        unimplemented!()
    }
    async fn decide_approval_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: RunId,
        _: &ApprovalDecision,
        _: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError> {
        unimplemented!()
    }
    async fn get_run(&self, _auth: &AuthContext, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        let mut state = self.state.lock().unwrap();
        if state.fail_get_run_times > 0 {
            state.fail_get_run_times -= 1;
            return Err(StoreError::Backend {
                message: "transient db error".to_owned(),
                source: None,
            });
        }
        state
            .runs
            .iter()
            .find(|r| r.id == run_id)
            .cloned()
            .ok_or(StoreError::RunNotFound(run_id))
    }
    async fn list_runs(
        &self,
        _auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError> {
        self.list_runs_calls.fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(state.runs.iter().take(limit).cloned().collect())
    }
    async fn count_distinct_inline_snapshot_shas(
        &self,
        _auth: &AuthContext,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.count_snapshot_shas_calls
            .fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let distinct = state
            .runs
            .iter()
            .take(limit)
            .filter(|r| r.workflow_id.is_none())
            .map(|r| r.workflow_sha256.as_str())
            .collect::<std::collections::HashSet<_>>();
        Ok(u64::try_from(distinct.len()).unwrap_or(u64::MAX))
    }
    async fn list_tasks(&self, _: &AuthContext, _: RunId) -> Result<Vec<WorkflowTask>, StoreError> {
        unimplemented!()
    }
    async fn get_latest_approval(
        &self,
        _: &AuthContext,
        _: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        unimplemented!()
    }
    async fn list_events(
        &self,
        _auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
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
    async fn get_revision(
        &self,
        _: &AuthContext,
        _: RevisionId,
    ) -> Result<WorkspaceRevision, StoreError> {
        unimplemented!()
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
    ) -> Result<IdempotentOutcome<WorkflowDetail>, StoreError> {
        unimplemented!()
    }
    async fn create_workflow_revision_idempotent(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: &IdempotencyKey,
        _: &CreateWorkflowRevisionRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, StoreError> {
        unimplemented!()
    }
    async fn update_workflow_metadata(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: &UpdateWorkflowMetadataRequest,
        _: DateTime<Utc>,
    ) -> Result<Workflow, StoreError> {
        unimplemented!()
    }
    async fn archive_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn get_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
    ) -> Result<WorkflowDetail, StoreError> {
        unimplemented!()
    }
    async fn list_workflows(
        &self,
        _auth: &AuthContext,
        _name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Workflow>, StoreError> {
        self.list_workflows_calls.fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(state.workflows.iter().take(limit).cloned().collect())
    }
    async fn list_workflow_revisions(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<Vec<WorkflowRevisionSummary>, StoreError> {
        unimplemented!()
    }
    async fn get_workflow_revision(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<WorkflowRevision, StoreError> {
        unimplemented!()
    }
    async fn list_runs_for_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError> {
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
        event_type: event_type.to_owned(),
        payload_json: serde_json::json!({ "seq": seq }),
        created_at: FixedClock.now(),
    }
}

pub(crate) async fn build_sse_loop(
    store: Arc<FakeStore>,
    bus: &BroadcastEventBus,
    cancel: CancellationToken,
    run_id: Option<RunId>,
    min_read_gap: Duration,
) -> (
    SseLoop,
    impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin,
    AuthContext,
) {
    let identity_store = Arc::new(InMemoryIdentityStore::default());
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
    let token_sha256 = hash_session_token("test-session-token");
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
    let auth = AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: "alice".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    };
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(SSE_CHANNEL_CAPACITY);
    let sse = SseLoop {
        tx,
        sub: bus.subscribe(),
        cancel,
        identity_store,
        run_store: store.clone(),
        workflow_store: store,
        clock: Arc::new(FixedClock),
        auth: auth.clone(),
        session_token_sha256: Some(token_sha256),
        run_id,
        min_read_gap,
        backoff: SSE_ERROR_BACKOFF_INITIAL,
        last_revalidated: tokio::time::Instant::now(),
    };
    let body = Sse::new(ReceiverStream::new(rx))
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
