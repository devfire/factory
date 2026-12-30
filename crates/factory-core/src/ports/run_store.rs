//! Run ports for the request plane: control-plane writes and read queries.

use crate::error::RunStoreError;
use crate::identity::AuthContext;
use crate::ids::{ApprovalId, IdempotencyKey, RunId, Sha256Hex, TaskId, WorkflowId};
use crate::model::{
    ApprovalDecision, ApprovalRequest, CreateRunRequest, IdempotentOutcome, InlineWorkflowSnapshot,
    LiveOutputChunk, RunEvent, RunSummary, TaskAttempt, WorkflowRun, WorkflowTask,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

/// Maximum number of events returned by a single `RunQueryStore::list_events` query.
///
/// Set to `501` so callers with a max public page size of `500` can request `limit + 1`
/// and accurately determine `has_more` even when `limit == 500`.
pub const MAX_EVENTS_PAGE_QUERY: u32 = 501;

/// Maximum number of events returned by a single `RunQueryStore::list_recent_events` query.
pub const MAX_RECENT_EVENTS_QUERY: u32 = 5_000;

/// Result of a run cancellation: the run as it stands, and whether this
/// call performed the transition to `cancelled`. Only a transition counts
/// as a cancellation; replaying a key or cancelling an already-cancelled
/// run with a fresh key is not a new cancellation.
#[derive(Debug, Clone)]
pub struct CancelRunOutcome {
    pub run: WorkflowRun,
    pub transitioned: bool,
}

/// Control-plane port: the user-initiated run writes.
#[async_trait]
pub trait RunControlStore: Send + Sync + 'static {
    /// Atomically creates a workflow run and its initial `DraftPlan` task under
    /// `(create_run:{tenant_id}:{user_id}, idempotency_key)`.
    ///
    /// Inline-run LLM provider and MCP server attachments on `req` are
    /// persisted in the same transaction; implementations must reject a
    /// request whose attachments they cannot persist.
    async fn create_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, RunStoreError>;

    /// Atomically resolves the approval gate `approval_id` under
    /// `(approval:{tenant_id}:{user_id}:{run_id}, key)` and schedules either
    /// `Implement` (on approve) or a new `DraftPlan` visit with feedback
    /// (on reject). A run outside `auth.tenant_id` behaves as if it did
    /// not exist.
    ///
    /// `approval_id` names the plan the reviewer saw. Implementations must
    /// return `InvalidTransition` when it is not the run's pending approval,
    /// never fall back to whichever gate is pending now.
    async fn decide_approval_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        approval_id: ApprovalId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, RunStoreError>;

    /// Atomically cancels an active run under
    /// `(cancel_run:{tenant_id}:{user_id}:{run_id}, key)`: pending
    /// approvals and non-terminal tasks become `cancelled`, running
    /// attempts become `cancelled`, and active leases are fenced by
    /// clearing their owner/expiry and bumping `lease_epoch`, so the
    /// lease heartbeater stops harness work on its next renewal.
    /// Recorded spend is retained. A run outside `auth.tenant_id`
    /// behaves as if it did not exist; a repository's `run_access`
    /// gates who may cancel its runs. An already-cancelled run returns
    /// as-is, while any other terminal status is `InvalidTransition`,
    /// so racing completion yields exactly one terminal state.
    /// [`CancelRunOutcome::transitioned`] is true only when this call
    /// moved the run to `cancelled`.
    async fn cancel_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        now: DateTime<Utc>,
    ) -> Result<CancelRunOutcome, RunStoreError>;
}

/// Keyset cursor for run lists ordered by `created_at DESC, id DESC`:
/// the sort key and id of the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunListCursor {
    pub created_at: DateTime<Utc>,
    pub id: RunId,
}

/// Whether the caller may decide a run's pending approval, and if not
/// why. The same rule the decision transaction enforces, exposed as a
/// query so pages can hide controls the caller would be refused (#470).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecisionAccess {
    MayDecide,
    MayNot { reason: String },
}

impl ApprovalDecisionAccess {
    #[must_use]
    pub const fn may_decide(&self) -> bool {
        matches!(self, Self::MayDecide)
    }
}

/// Tenant-scoped run read port.
#[async_trait]
pub trait RunQueryStore: Send + Sync + 'static {
    async fn get_run(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<WorkflowRun, RunStoreError>;

    /// Whether `auth` may decide approvals for `run_id`: repository
    /// `run_access` plus separation of duties. A run outside
    /// `auth.tenant_id` behaves as if it did not exist.
    async fn approval_decision_access(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<ApprovalDecisionAccess, RunStoreError>;

    /// Lists runs ordered by `created_at DESC, id DESC`. `after` is the
    /// keyset cursor of the last row of the previous page (`None` for
    /// the first page), so rows removed between pages cannot shift the
    /// window and skip rows. The returned runs carry an empty
    /// `workflow_yaml`: lists never load it (see
    /// [`Self::get_run`]).
    async fn list_runs(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError>;

    /// The newest runs started from one saved workflow, newest first.
    /// Returns [`RunStoreError::WorkflowNotFound`] for a workflow the tenant
    /// does not have. Like [`Self::list_runs`], the returned runs carry
    /// an empty `workflow_yaml`.
    async fn list_workflow_runs(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError>;

    /// Lists the tenant's newest runs like [`Self::list_runs`], without
    /// loading `workflow_yaml`/`prompt`.
    ///
    /// The default implementation trims `list_runs` for stores without a
    /// dedicated query.
    async fn list_run_summaries(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        let runs = self.list_runs(auth, limit, None).await?;
        Ok(runs.into_iter().map(RunSummary::from).collect())
    }

    /// Lists the tenant's newest runs of the exact definition
    /// `workflow_sha256`, however many other runs were created since.
    async fn list_runs_by_workflow_sha(
        &self,
        auth: &AuthContext,
        workflow_sha256: &Sha256Hex,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError>;

    /// Lists the tenant's distinct inline (`workflow_id IS NULL`) workflow
    /// definitions, newest first, up to `limit` rows, without loading
    /// `workflow_yaml`/`prompt`. Grouping happens over every inline run,
    /// so an older inline definition is never pushed out by newer runs
    /// of saved workflows.
    ///
    /// The default implementation groups [`Self::list_runs`] for stores
    /// without a dedicated query; the PostgreSQL store overrides it with
    /// a `GROUP BY` aggregation, so the workflows page, the live stream,
    /// and the raw run list never disagree about which snapshots exist.
    async fn list_inline_snapshots(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<InlineWorkflowSnapshot>, RunStoreError> {
        let runs = self.list_runs(auth, limit, None).await?;
        let mut by_sha: std::collections::HashMap<String, InlineWorkflowSnapshot> =
            std::collections::HashMap::new();
        for run in runs.into_iter().filter(|r| r.workflow_id.is_none()) {
            if let Some(snapshot) = by_sha.get_mut(run.workflow_sha256.as_str()) {
                snapshot.runs_count += 1;
                if run.created_at > snapshot.latest_run_at {
                    snapshot.latest_run_at = run.created_at;
                    snapshot.workflow_name = run.workflow_name;
                }
                continue;
            }
            by_sha.insert(
                run.workflow_sha256.as_str().to_owned(),
                InlineWorkflowSnapshot {
                    workflow_sha256: run.workflow_sha256,
                    runs_count: 1,
                    latest_run_at: run.created_at,
                    workflow_name: run.workflow_name,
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
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, RunStoreError>;

    /// Lists all attempts of a run's tasks, oldest first per task.
    ///
    /// Tenant-scoped like [`Self::list_tasks`]: attempts of a run outside
    /// `auth.tenant_id` are never returned.
    async fn list_attempts(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<TaskAttempt>, RunStoreError>;

    /// Fetches one task of a run without loading the run's other tasks.
    ///
    /// Returns [`RunStoreError::TaskNotFound`] when the task is not in the
    /// run (or the run is not in `auth.tenant_id`). The default derives
    /// the result from [`Self::list_tasks`]; stores with a dedicated
    /// single-row query override it.
    async fn get_task(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
    ) -> Result<WorkflowTask, RunStoreError> {
        self.list_tasks(auth, run_id)
            .await?
            .into_iter()
            .find(|t| t.id == task_id)
            .ok_or(RunStoreError::TaskNotFound(task_id))
    }

    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, RunStoreError>;

    /// Lists append-only run events strictly after `after_seq`, bounded to `1..=MAX_EVENTS_PAGE_QUERY`.
    ///
    /// `seq` is a per-run counter allocated in commit order (see
    /// `workflow_runs.next_event_seq` in `factory-store-pg`): a poller that
    /// advances its cursor to the highest seq it has seen can never skip an
    /// event that commits later, and a rolled-back writer leaves no gap.
    async fn list_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError>;

    /// Live output of a run's steps with `seq > after_seq`, oldest first.
    /// Required: every store must state explicitly how it serves live
    /// output (the PostgreSQL store reads persisted chunks; test doubles
    /// return an empty list) instead of silently inheriting "no output".
    async fn list_task_output(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<LiveOutputChunk>, RunStoreError>;

    /// Lists the newest `limit` events of a run, oldest first, bounded to
    /// `1..=MAX_RECENT_EVENTS_QUERY`.
    async fn list_recent_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError>;
}
