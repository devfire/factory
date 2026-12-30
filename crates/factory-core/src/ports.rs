use crate::error::{HarnessError, RunStoreError, SkillStoreError};
use crate::identity::AuthContext;
use crate::ids::SkillId;
use crate::ids::{
    ArtifactId, IdempotencyKey, RelativeArtifactPath, RunId, Sha256Hex, TaskId, WorkflowId,
};
use crate::model::{
    Artifact, ArtifactSummary, CreateWorkflowRequest, CreateWorkflowRevisionRequest,
    HarnessRequest, IdempotentOutcome, OutputSink, RunSummary, TaskOutcome,
    UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail, WorkflowRevision,
    WorkflowRevisionSummary,
};
use crate::skill::{CreateSkillRequest, PatchSkillRequest, Skill};
mod queue;
mod run_store;
mod transitions;
mod worker_store;

pub use self::queue::{QueueStats, QueueStatsStore};
pub use self::run_store::{
    ApprovalDecisionAccess, CancelRunOutcome, MAX_EVENTS_PAGE_QUERY, MAX_RECENT_EVENTS_QUERY,
    RunControlStore, RunListCursor, RunQueryStore,
};
pub use self::transitions::{
    CompleteTaskTransition, FailTaskTransition, FailureMessage, LeaseFence, NewArtifact,
    NewWorkspaceRevision, NextRunAction, ScheduleRetryTransition, SweepReport,
};
pub use self::worker_store::{FinishAttemptRequest, RunWorkerStore};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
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

/// An artifact to persist under a task of a run.
#[derive(Debug, Clone)]
pub struct PutArtifactRequest {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub logical_path: RelativeArtifactPath,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// One byte range of an artifact plus the metadata a paged download needs.
///
/// `body` holds only the requested slice `[offset, offset + limit)`
/// clamped to the payload; `total_bytes` is the full payload length so
/// callers can compute the next page without loading the whole artifact.
#[derive(Debug, Clone)]
pub struct ArtifactSlice {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub logical_path: RelativeArtifactPath,
    pub sha256: Sha256Hex,
    pub total_bytes: u64,
    pub body: Vec<u8>,
}

/// Content-addressed artifact storage port (PostgreSQL `BYTEA` in v1, swappable to S3 later).
#[async_trait]
pub trait ArtifactStore: Send + Sync + 'static {
    async fn get_artifact(
        &self,
        auth: &AuthContext,
        artifact_id: ArtifactId,
    ) -> Result<Artifact, RunStoreError>;
    /// Fetches only the byte range `[offset, offset + limit)` of an
    /// artifact (`limit: None` reads to the end), clamped to the payload.
    ///
    /// Returns [`RunStoreError::ArtifactNotFound`] for an artifact outside
    /// `auth.tenant_id`. The default slices [`Self::get_artifact`];
    /// stores that can range-read the payload override it so a page
    /// request never transfers the whole artifact.
    async fn get_artifact_slice(
        &self,
        auth: &AuthContext,
        artifact_id: ArtifactId,
        offset: u64,
        limit: Option<u64>,
    ) -> Result<ArtifactSlice, RunStoreError> {
        let artifact = self.get_artifact(auth, artifact_id).await?;
        let total_bytes = u64::try_from(artifact.body.len()).unwrap_or(u64::MAX);
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(artifact.body.len());
        let end = start
            .saturating_add(usize::try_from(limit.unwrap_or(total_bytes)).unwrap_or(usize::MAX))
            .min(artifact.body.len());
        Ok(ArtifactSlice {
            run_id: artifact.run_id,
            task_id: artifact.task_id,
            logical_path: artifact.logical_path,
            sha256: artifact.sha256,
            total_bytes,
            body: artifact.body.get(start..end).unwrap_or_default().to_vec(),
        })
    }
    /// Lists artifact metadata for a run without loading binary payloads,
    /// in ascending chronological order (`created_at`, then `id`).
    /// Consumers that take the latest artifact for a path rely on this
    /// ordering (they scan from the end).
    async fn list_artifact_summaries(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, RunStoreError>;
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
        output: OutputSink,
        trace: crate::trace::TraceSink,
    ) -> Result<TaskOutcome, HarnessError>;
}

/// Persistence port for first-class, revisioned workflow definitions.
///
/// Separate from the run ports and `ArtifactStore` so callers and test doubles only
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
    ) -> Result<IdempotentOutcome<WorkflowDetail>, RunStoreError>;

    /// Publishes a new immutable revision of an existing active workflow,
    /// deduplicated by `(create_workflow_revision:{tenant_id}:{user_id}:{workflow_id}, idempotency_key)`.
    async fn create_workflow_revision_idempotent(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowRevisionRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, RunStoreError>;

    /// Updates mutable metadata (`description` only; `name` is immutable).
    async fn update_workflow_metadata(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        req: &UpdateWorkflowMetadataRequest,
        now: DateTime<Utc>,
    ) -> Result<Workflow, RunStoreError>;

    /// Soft-deletes (archives) a workflow by setting `archived_at`.
    /// Idempotent if already archived; preserves revisions and run lineage.
    async fn archive_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;

    /// Fetches a workflow and its latest revision (including archived workflows
    /// so historical run links remain inspectable).
    async fn get_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
    ) -> Result<WorkflowDetail, RunStoreError>;

    /// Lists active (non-archived) workflows, optionally filtered by exact `name`.
    ///
    /// Ordered by `updated_at DESC, id ASC`. `after` is the keyset cursor
    /// of the last row of the previous page (`None` for the first page), so
    /// rows inserted or removed between pages cannot shift the window.
    async fn list_workflows(
        &self,
        auth: &AuthContext,
        name: Option<&str>,
        limit: u32,
        after: Option<WorkflowListCursor>,
    ) -> Result<Vec<Workflow>, RunStoreError>;

    /// Lists revision summaries for a workflow in descending revision order.
    ///
    /// `after` is the last revision number already returned (`None` for the
    /// first page); only revisions below it are returned.
    async fn list_workflow_revisions(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        after: Option<u32>,
    ) -> Result<Vec<WorkflowRevisionSummary>, RunStoreError>;

    /// Fetches a specific immutable revision of a workflow.
    async fn get_workflow_revision(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        revision: u32,
    ) -> Result<WorkflowRevision, RunStoreError>;

    /// Lists runs associated with `workflow_id` in descending creation order.
    async fn list_runs_for_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError>;
}

/// Keyset cursor for workflow lists ordered by `created_at DESC, id ASC`:
/// the sort key and id of the last row of the previous page. `created_at`
/// never changes, so publishing a revision cannot move a workflow across
/// a page boundary and make a paged reader skip it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkflowListCursor {
    pub created_at: DateTime<Utc>,
    pub id: WorkflowId,
}

/// Keyset cursor for skill lists ordered by `name ASC, id ASC`: the sort
/// key and id of the last row of the previous page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillListCursor {
    pub name: String,
    pub id: SkillId,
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
    ) -> Result<Skill, SkillStoreError>;

    /// Patches a skill's description and/or Markdown content.
    async fn patch_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
        req: &PatchSkillRequest,
        now: DateTime<Utc>,
    ) -> Result<Skill, SkillStoreError>;

    /// Deletes a skill. Its content blob remains until the bounded
    /// orphan-prune sweep reclaims it.
    async fn delete_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
        now: DateTime<Utc>,
    ) -> Result<(), SkillStoreError>;

    /// Fetches one skill by id within the caller's tenant.
    async fn get_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
    ) -> Result<Skill, SkillStoreError>;

    /// Lists skills in the caller's tenant, name-ordered and page-bounded.
    ///
    /// Ordered by `name ASC, id ASC`. `after` is the keyset cursor of the
    /// last row of the previous page (`None` for the first page).
    async fn list_skills(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<SkillListCursor>,
    ) -> Result<Vec<Skill>, SkillStoreError>;

    /// Loads the immutable skill snapshot captured for `run_id` at run
    /// creation, name-ordered. Empty when the run captured no skills.
    async fn load_run_skills(
        &self,
        tenant_id: uuid::Uuid,
        run_id: crate::ids::RunId,
    ) -> Result<Vec<crate::skill::SkillSnapshotEntry>, SkillStoreError>;
}
