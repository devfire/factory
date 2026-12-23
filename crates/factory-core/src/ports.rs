use crate::error::{HarnessError, StoreError};
use crate::identity::AuthContext;
use crate::ids::{
    ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RelativeArtifactPath,
    RevisionId, RunId, TaskId, WorkerId, WorkflowId,
};
use crate::model::{
    ApprovalDecision, ApprovalRequest, Artifact, ArtifactSummary, AttemptErrorKind, AttemptStatus,
    ClaimedTask, CostUsd, CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest,
    HarnessRequest, IdempotentOutcome, RunEvent, TaskAttempt, TaskOutcome,
    UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail, WorkflowRevision,
    WorkflowRevisionSummary, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use crate::skill::{CreateSkillRequest, PatchSkillRequest, Skill, SkillId};
mod transitions;

pub use self::transitions::{
    CompleteTaskTransition, FailTaskTransition, FailureMessage, LeaseFence, NewArtifact,
    NewWorkspaceRevision, NextRunAction, ScheduleRetryTransition, SweepReport,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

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

/// Maximum number of events returned by a single `RunStore::list_events` query.
///
/// Set to `501` so callers with a max public page size of `500` can request `limit + 1`
/// and accurately determine `has_more` even when `limit == 500`.
pub const MAX_EVENTS_PAGE_QUERY: u32 = 501;

/// Consumer-owned persistence and coordination port.
#[async_trait]
pub trait RunStore: Send + Sync + 'static {
    /// Atomically creates a workflow run and its initial `DraftPlan` task under
    /// `(create_run:{tenant_id}:{user_id}, idempotency_key)`.
    async fn create_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError>;

    /// Like [`Self::create_run_idempotent`], persisting inline-run LLM
    /// provider attachments in the creation transaction (issue #52).
    /// The default implementation ignores `llm_provider_ids` (stores
    /// without a join table); execution then fails closed for attached
    /// kinds. The PG store overrides this with the atomic version.
    async fn create_run_idempotent_with_llm_providers(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        _llm_provider_ids: &[uuid::Uuid],
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        self.create_run_idempotent(auth, idempotency_key, req, now)
            .await
    }

    /// Like [`Self::create_run_idempotent_with_llm_providers`], additionally
    /// persisting inline-run MCP server attachments in the creation
    /// transaction. Carries BOTH id sets so neither is silently dropped:
    /// the default fails closed when `mcp_server_ids` is non-empty (stores
    /// without MCP support must not silently drop attachments); the PG
    /// store overrides this with the atomic version.
    async fn create_run_idempotent_with_attachments(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        llm_provider_ids: &[uuid::Uuid],
        mcp_server_ids: &[uuid::Uuid],
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        if !mcp_server_ids.is_empty() {
            return Err(StoreError::InvalidMcpServer {
                reason: "this store does not persist MCP server run attachments".to_owned(),
            });
        }
        self.create_run_idempotent_with_llm_providers(
            auth,
            idempotency_key,
            req,
            llm_provider_ids,
            now,
        )
        .await
    }

    /// Records the resolved MCP servers granted to a running attempt,
    /// fenced by `(lease_owner, lease_epoch)`. Default drops the audit
    /// record (like [`Self::record_attempt_skills`]); durable stores override.
    async fn record_attempt_mcp_servers(
        &self,
        _attempt_id: crate::ids::AttemptId,
        _task_id: TaskId,
        _lease_owner: &WorkerId,
        _lease_epoch: crate::ids::LeaseEpoch,
        _servers: &[crate::mcp::ResolvedMcpServerRef],
    ) -> Result<(), StoreError> {
        Ok(())
    }

    /// Atomically claims the next `Ready` task using `FOR UPDATE SKIP LOCKED`,
    /// incrementing `lease_epoch` and setting `lease_expires_at`. The expiry
    /// comes from the store's clock, never `now`, so worker skew cannot move it.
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
        error_kind: Option<AttemptErrorKind>,
        // Pinned LLM connection for single-provider grants (issue #52
        // Phase 2 spend-ledger attribution); `None` otherwise.
        llm_provider_id: Option<uuid::Uuid>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Records the resolved skills (`[{"name", "sha256"}]`) mounted for a
    /// running attempt, fenced by `(lease_owner, lease_epoch)`. The
    /// default implementation drops the audit record; durable stores
    /// override it (the PG store persists `task_attempts.skills_json`).
    async fn record_attempt_skills(
        &self,
        _attempt_id: crate::ids::AttemptId,
        _task_id: TaskId,
        _lease_owner: &WorkerId,
        _lease_epoch: crate::ids::LeaseEpoch,
        _skills: &[crate::skill::ResolvedSkillRef],
    ) -> Result<(), StoreError> {
        Ok(())
    }

    /// Adds observed spend to the attempt, its run and each LLM connection in
    /// one transaction. Not lease-fenced (the money is spent whoever owns the
    /// task now) and idempotent per attempt: repeat calls change nothing.
    async fn record_attempt_spend(
        &self,
        attempt_id: AttemptId,
        cost_usd: CostUsd,
        llm_debits: &[(uuid::Uuid, CostUsd)],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Atomically commits a fenced task completion, optional output revision,
    /// next task / approval gate / run finish, and appends `run_events`.
    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Atomically fails a fenced task and its run. `OutcomeUnknown` records
    /// on the task that side effects may have happened; the run still fails,
    /// as on lease expiry, for an operator to check and resubmit.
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
    /// `(approval:{tenant_id}:{user_id}:{run_id}, key)` and schedules either
    /// `Implement` (on approve) or a new `DraftPlan` visit with feedback
    /// (on reject). A run outside `auth.tenant_id` behaves as if it did
    /// not exist.
    async fn decide_approval_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError>;

    async fn get_run(&self, auth: &AuthContext, run_id: RunId) -> Result<WorkflowRun, StoreError>;
    async fn list_runs(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError>;
    /// Counts distinct `workflow_sha256` values among the tenant's newest
    /// `limit` runs whose `workflow_id IS NULL` (inline snapshots), without
    /// loading full runs — in particular without `workflow_yaml`/`prompt`.
    /// This is the lightweight counterpart to scanning [`Self::list_runs`]
    /// for the workflows-page snapshot count, which SSE polling otherwise
    /// repeats per tick per connected client.
    ///
    /// The default implementation derives the count from `list_runs` for
    /// stores without a dedicated query; the PostgreSQL store overrides it
    /// with a `COUNT(DISTINCT ...)` over a bounded subquery.
    async fn count_distinct_inline_snapshot_shas(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let runs = self.list_runs(auth, limit).await?;
        let distinct = runs
            .iter()
            .filter(|r| r.workflow_id.is_none())
            .map(|r| r.workflow_sha256.as_str())
            .collect::<std::collections::HashSet<_>>();
        Ok(u64::try_from(distinct.len()).unwrap_or(u64::MAX))
    }
    async fn list_tasks(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, StoreError>;
    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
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
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError>;
    /// Fetches a workspace revision owned by a run in `auth.tenant_id`.
    async fn get_revision(
        &self,
        auth: &AuthContext,
        revision_id: RevisionId,
    ) -> Result<WorkspaceRevision, StoreError>;
}

/// Content-addressed artifact storage port (PostgreSQL `BYTEA` in v1, swappable to S3 later).
#[async_trait]
pub trait ArtifactStore: Send + Sync + 'static {
    #[allow(clippy::too_many_arguments)]
    async fn put_artifact(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
        logical_path: RelativeArtifactPath,
        content_type: &str,
        body: Vec<u8>,
        now: DateTime<Utc>,
    ) -> Result<Artifact, StoreError>;

    async fn get_artifact(
        &self,
        auth: &AuthContext,
        artifact_id: ArtifactId,
    ) -> Result<Artifact, StoreError>;
    async fn list_artifacts(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<Artifact>, StoreError>;
    /// Lists artifact metadata for a run without loading binary payloads,
    /// in ascending chronological order (`created_at`, then `id`).
    /// Consumers that take the latest artifact for a path rely on this
    /// ordering (they scan from the end).
    async fn list_artifact_summaries(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, StoreError>;
}

// Session/identity persistence lives in `crate::identity::IdentityStore`.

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

/// Persistence port for first-class, revisioned workflow definitions.
///
/// Separate from `RunStore` and `ArtifactStore` so callers and test doubles only
/// depend on the persistence operations they use.
#[async_trait]
pub trait WorkflowStore: Send + Sync + 'static {
    /// Creates a new workflow and its initial revision `1`, deduplicated by
    /// `(create_workflow:{tenant_id}:{user_id}, idempotency_key)`.
    async fn create_workflow_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowDetail>, StoreError>;

    /// Publishes a new immutable revision of an existing active workflow,
    /// deduplicated by `(create_workflow_revision:{tenant_id}:{user_id}:{workflow_id}, idempotency_key)`.
    async fn create_workflow_revision_idempotent(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowRevisionRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, StoreError>;

    /// Updates mutable metadata (`description` only; `name` is immutable).
    async fn update_workflow_metadata(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        req: &UpdateWorkflowMetadataRequest,
        now: DateTime<Utc>,
    ) -> Result<Workflow, StoreError>;

    /// Soft-deletes (archives) a workflow by setting `archived_at`.
    /// Idempotent if already archived; preserves revisions and run lineage.
    async fn archive_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Fetches a workflow and its latest revision (including archived workflows
    /// so historical run links remain inspectable).
    async fn get_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
    ) -> Result<WorkflowDetail, StoreError>;

    /// Lists active (non-archived) workflows, optionally filtered by exact `name`.
    async fn list_workflows(
        &self,
        auth: &AuthContext,
        name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Workflow>, StoreError>;

    /// Lists revision summaries for a workflow in descending revision order.
    async fn list_workflow_revisions(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
    ) -> Result<Vec<WorkflowRevisionSummary>, StoreError>;

    /// Fetches a specific immutable revision of a workflow.
    async fn get_workflow_revision(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        revision: u32,
    ) -> Result<WorkflowRevision, StoreError>;

    /// Lists runs associated with `workflow_id` in descending creation order.
    async fn list_runs_for_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError>;
}

/// Persistence port for `SKILL.md` skills.
///
/// Write methods enforce tenant-admin RBAC at the store layer (fail closed
/// for member roles, mirroring `WorkflowStore`); the page size of every
/// list query is clamped server-side.
#[async_trait]
pub trait SkillStore: Send + Sync + 'static {
    /// Creates (or replaces the content blob of) a skill from raw `SKILL.md`.
    async fn create_skill(
        &self,
        auth: &AuthContext,
        req: &CreateSkillRequest,
        now: DateTime<Utc>,
    ) -> Result<Skill, StoreError>;

    /// Patches a skill's description and/or Markdown content.
    async fn patch_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
        req: &PatchSkillRequest,
        now: DateTime<Utc>,
    ) -> Result<Skill, StoreError>;

    /// Deletes a skill. Its content blob remains until the bounded
    /// orphan-prune sweep reclaims it.
    async fn delete_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Fetches one skill by id within the caller's tenant.
    async fn get_skill(&self, auth: &AuthContext, skill_id: SkillId) -> Result<Skill, StoreError>;

    /// Lists skills in the caller's tenant, name-ordered and page-bounded.
    async fn list_skills(&self, auth: &AuthContext, limit: u32) -> Result<Vec<Skill>, StoreError>;

    /// Loads the immutable skill snapshot captured for `run_id` at run
    /// creation, name-ordered. Empty when the run captured no skills.
    async fn load_run_skills(
        &self,
        tenant_id: uuid::Uuid,
        run_id: crate::ids::RunId,
    ) -> Result<Vec<crate::skill::SkillSnapshotEntry>, StoreError>;
}
