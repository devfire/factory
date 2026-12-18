use crate::error::StoreError;
use crate::identity::AuthContext;
use crate::ids::{IdempotencyKey, WorkflowId};
use crate::model::{
    CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome,
    UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail, WorkflowRevision,
    WorkflowRevisionSummary, WorkflowRun,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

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
