use crate::error::{DomainError, HarnessError, StoreError};
use crate::ids::{
    ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch,
    RelativeArtifactPath, RevisionId, RunId, Sha256Hex, StateName, TaskId, WorkerId,
};
use crate::model::{
    ApprovalBinding, ApprovalDecision, ApprovalRequest, Artifact, ArtifactSummary,
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, CreateRunRequest,
    HarnessRequest, IdempotentOutcome, MAX_ARTIFACT_BYTES, RunEvent,
    RunStatus, TaskAttempt, TaskOutcome, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub use crate::workflow_port::WorkflowStore;

/// Clock port for deterministic testing (never call `Utc::now()` directly inside business logic).
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
}

/// Production wall-clock implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Parameters for atomically completing a task and scheduling the next state.
#[derive(Debug, Clone)]
pub struct CompleteTaskTransition {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub lease_owner: WorkerId,
    pub lease_epoch: LeaseEpoch,
    pub output_json: serde_json::Value,
    pub output_revision: Option<NewWorkspaceRevision>,
    pub artifacts: Vec<NewArtifact>,
    pub cost_delta_usd: CostUsd,
    pub active_seconds_delta: u64,
    pub next: NextRunAction,
}

/// Validated, pre-hashed artifact staged for atomic persistence during task completion.
#[derive(Debug, Clone)]
pub struct NewArtifact {
    id: ArtifactId,
    logical_path: RelativeArtifactPath,
    content_type: String,
    sha256: Sha256Hex,
    body: Vec<u8>,
}

impl NewArtifact {
    /// Validates payload size against [`MAX_ARTIFACT_BYTES`], assigns an [`ArtifactId`],
    /// and computes the content SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::ArtifactTooLarge` when `body` exceeds
    /// [`MAX_ARTIFACT_BYTES`] (or cannot fit in an `i32` length).
    pub fn new(
        logical_path: RelativeArtifactPath,
        content_type: impl Into<String>,
        body: Vec<u8>,
    ) -> Result<Self, DomainError> {
        if body.len() > MAX_ARTIFACT_BYTES || i32::try_from(body.len()).is_err() {
            return Err(DomainError::ArtifactTooLarge {
                path: logical_path.as_str(),
                max_bytes: MAX_ARTIFACT_BYTES,
            });
        }
        let sha256 = Sha256Hex::digest_bytes(&body);
        Ok(Self {
            id: ArtifactId::new(),
            logical_path,
            content_type: content_type.into(),
            sha256,
            body,
        })
    }

    #[must_use]
    pub const fn id(&self) -> ArtifactId {
        self.id
    }

    #[must_use]
    pub const fn logical_path(&self) -> &RelativeArtifactPath {
        &self.logical_path
    }

    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    #[must_use]
    pub const fn sha256(&self) -> &Sha256Hex {
        &self.sha256
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Converts this staged artifact into a persisted [`Artifact`] record.
    #[must_use]
    pub fn into_artifact(self, run_id: RunId, task_id: TaskId, created_at: DateTime<Utc>) -> Artifact {
        Artifact {
            id: self.id,
            run_id,
            task_id,
            logical_path: self.logical_path,
            content_type: self.content_type,
            sha256: self.sha256,
            body: self.body,
            created_at,
        }
    }
}

/// New immutable workspace revision produced by a task.
#[derive(Debug, Clone)]
pub struct NewWorkspaceRevision {
    pub repo_url: String,
    pub base_commit_sha: String,
    pub revision_ref: String,
    pub parent_revision_id: Option<RevisionId>,
}

/// Parameters for atomically failing a fenced task.
#[derive(Debug, Clone)]
pub struct FailTaskTransition {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub lease_owner: WorkerId,
    pub lease_epoch: LeaseEpoch,
    pub task_status: TaskStatus,
    pub error_code: String,
    pub message: String,
    /// Spend observed before the failure; debited from the run so a
    /// failed attempt is not free.
    pub cost_delta_usd: CostUsd,
    /// Active harness time before the failure, in whole seconds (rounded
    /// up); charged against the run so it cannot be evaded by failing.
    pub active_seconds_delta: u64,
}

/// Parameters for atomically scheduling a fenced retry with persisted `next_run_at`.
#[derive(Debug, Clone)]
pub struct ScheduleRetryTransition {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub lease_owner: WorkerId,
    pub lease_epoch: LeaseEpoch,
    pub next_run_at: DateTime<Utc>,
    pub error_code: String,
    pub message: String,
    /// Spend observed before the failure; debited from the run so a
    /// retried attempt is not free.
    pub cost_delta_usd: CostUsd,
    /// Active harness time before the failure, in whole seconds (rounded
    /// up); charged against the run so retries consume `max_active_seconds`.
    pub active_seconds_delta: u64,
}

/// Counts of state transitions performed during a lock-free maintenance sweep.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepReport {
    pub reclaimed_ready: u64,
    pub marked_outcome_unknown: u64,
    pub promoted_retries: u64,
    pub expired_approvals: u64,
    pub timed_out_runs: u64,
    pub expired_sessions: u64,
    pub pruned_idempotency_keys: u64,
}

/// Atomic next action committed alongside task completion.
#[derive(Debug, Clone)]
pub enum NextRunAction {
    /// Schedule a follow-up task in `Ready` state.
    ScheduleTask {
        state_name: StateName,
        idempotency_policy: crate::model::IdempotencyPolicy,
        input_json: serde_json::Value,
        use_output_revision: bool,
    },
    /// Pause the run at a human approval gate bound to the generated plan artifact.
    WaitForApproval {
        state_name: StateName,
        binding: ApprovalBinding,
        prompt: String,
        timeout: Duration,
    },
    /// Finish the workflow run with a terminal status.
    FinishRun { status: RunStatus },
}

/// Maximum number of events returned by a single `RunStore::list_events` query.
///
/// Set to `501` so callers with a max public page size of `500` can request `limit + 1`
/// and accurately determine `has_more` even when `limit == 500`.
pub const MAX_EVENTS_PAGE_QUERY: u32 = 501;

/// Consumer-owned persistence and coordination port.
#[async_trait]
pub trait RunStore: Send + Sync + 'static {
    /// Atomically creates a workflow run and its initial `DraftPlan` task under
    /// `(create_run:{principal}, idempotency_key)`.
    async fn create_run_idempotent(
        &self,
        principal: &str,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError>;

    /// Atomically claims the next `Ready` task using `FOR UPDATE SKIP LOCKED`,
    /// incrementing `lease_epoch` and setting `lease_expires_at`.
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError>;

    /// Renews a task's lease if `(lease_owner, lease_epoch)` still match.
    async fn renew_lease(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Persists execution intent before launching an external harness.
    ///
    /// Implementations may commit a run/task failure before returning
    /// `Err(StoreError::BudgetExceeded)` (the budget check and failure
    /// commit are one transaction); callers must not retry the call as if
    /// nothing was recorded.
    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        external_id: &ExternalExecutionId,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError>;

    /// Records the completion of a `TaskAttempt` only while the caller's lease
    /// still holds the task and the attempt is still `running`; otherwise
    /// returns `StoreError::StaleLease` without touching the attempt row.
    #[allow(clippy::too_many_arguments)]
    async fn record_attempt_finished(
        &self,
        attempt_id: AttemptId,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        status: AttemptStatus,
        exit_code: Option<i32>,
        cost_usd: Option<CostUsd>,
        error_kind: Option<AttemptErrorKind>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Atomically commits a fenced task completion, optional output revision,
    /// next task / approval gate / run finish, and appends `run_events`.
    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Atomically fails a fenced task. `Failed` also marks the run failed;
    /// `OutcomeUnknown` leaves the run untouched (shutdown/lease-expiry
    /// reconciliation, not a run failure).
    async fn fail_task_fenced(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Atomically transitions a fenced running task to `RetryScheduled` with `next_run_at`.
    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Runs atomic maintenance sweeps (no leader election): reclaim expired leases, promote
    /// due retries, expire pending approvals, and enforce `wall_clock_deadline_at`.
    async fn sweep_maintenance(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, StoreError>;

    /// Atomically resolves a pending approval gate under
    /// `(approval:{reviewer}:{run_id}, key)` and schedules either `Implement`
    /// (on approve) or a new `DraftPlan` visit with feedback (on reject).
    async fn decide_approval_idempotent(
        &self,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        reviewer: &str,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError>;

    async fn get_run(&self, run_id: RunId) -> Result<WorkflowRun, StoreError>;
    async fn list_runs(&self, limit: u32) -> Result<Vec<WorkflowRun>, StoreError>;
    async fn list_tasks(&self, run_id: RunId) -> Result<Vec<WorkflowTask>, StoreError>;
    async fn get_latest_approval(
        &self,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError>;
    /// Lists append-only run events strictly after `after_seq`, bounded to `1..=MAX_EVENTS_PAGE_QUERY`.
    ///
    /// `seq` is a per-run counter allocated in commit order (see
    /// `workflow_runs.next_event_seq` in `factory-store-pg`): a poller that
    /// advances its cursor to the highest seq it has seen can never skip an
    /// event that commits later, and a rolled-back writer leaves no gap.
    async fn list_events(
        &self,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError>;
    async fn get_revision(&self, revision_id: RevisionId) -> Result<WorkspaceRevision, StoreError>;
}

/// Content-addressed artifact storage port (PostgreSQL `BYTEA` in v1, swappable to S3 later).
#[async_trait]
pub trait ArtifactStore: Send + Sync + 'static {
    async fn put_artifact(
        &self,
        run_id: RunId,
        task_id: TaskId,
        logical_path: RelativeArtifactPath,
        content_type: &str,
        body: Vec<u8>,
        now: DateTime<Utc>,
    ) -> Result<Artifact, StoreError>;

    async fn get_artifact(&self, artifact_id: ArtifactId) -> Result<Artifact, StoreError>;
    async fn list_artifacts(&self, run_id: RunId) -> Result<Vec<Artifact>, StoreError>;
    /// Lists artifact metadata for a run without loading binary payloads,
    /// in ascending chronological order (`created_at`, then `id`).
    /// Consumers that take the latest artifact for a path rely on this
    /// ordering (they scan from the end).
    async fn list_artifact_summaries(
        &self,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, StoreError>;
}

/// Persisted opaque UI session record resolved by `SHA-256(session_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSession {
    pub principal: String,
    /// `SHA-256` of the API key that minted this session; callers must verify
    /// the key is still active so sessions do not outlive key rotation.
    pub api_key_sha256: Sha256Hex,
    pub expires_at: DateTime<Utc>,
}

/// Parameters for persisting a newly minted UI session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUiSession {
    /// `SHA-256` of the raw opaque session token sent in the `HttpOnly` cookie.
    pub token_sha256: Sha256Hex,
    pub principal: String,
    /// `SHA-256` of the API key that minted this session.
    pub api_key_sha256: Sha256Hex,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Shared persistence port for opaque Web UI sessions (PostgreSQL in production).
///
/// Only `SHA-256(session_id)` is stored—never the raw cookie value—so a read-only
/// database leak cannot forge session cookies or prefix-derived CSRF tokens.
#[async_trait]
pub trait SessionStore: Send + Sync + 'static {
    /// Persists a new session record.
    async fn create_session(&self, session: &NewUiSession) -> Result<(), StoreError>;

    /// Resolves a non-expired session by `SHA-256(session_id)` at `now`.
    async fn resolve_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<UiSession>, StoreError>;

    /// Revokes a session by `SHA-256(session_id)`. No-op if absent.
    async fn revoke_session(&self, token_sha256: &Sha256Hex) -> Result<(), StoreError>;

    /// Deletes up to `limit` expired sessions (`expires_at <= now`), returning the count removed.
    async fn purge_expired_sessions(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError>;
}

/// Isolated execution harness port (`BubblewrapRunner` in v1; locked by Phase 0 findings).
#[async_trait]
pub trait HarnessRunner: Send + Sync + 'static {
    async fn execute(
        &self,
        req: HarnessRequest,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError>;
}
