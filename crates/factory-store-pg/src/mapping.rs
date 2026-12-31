mod runs;

use std::str::FromStr;

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::ids::{
    ApprovalId, ArtifactId, CommitSha, LeaseEpoch, RelativeArtifactPath, RevisionId, RunId,
    Sha256Hex, StateName, TaskId, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalRequest, ApprovalStatus, Artifact, ArtifactSummary, IdempotencyPolicy,
    RunEvent, RunEventKind, TaskStatus, WorkflowTask, WorkspaceRevision,
};
use factory_core::ports::ArtifactSlice;
use sqlx::FromRow;
use uuid::Uuid;

pub(crate) use self::runs::{
    InlineSnapshotRow, RUN_LIST_COLUMNS, RunBudgetsRow, RunListRow, RunRow, RunSummaryRow,
    encode_run_status, run_summary_query,
};

#[derive(FromRow)]
pub(crate) struct IdempotencyKeyRow {
    pub request_fingerprint: String,
    pub state: String,
    pub response_json: Option<serde_json::Value>,
}

#[derive(FromRow)]
pub(crate) struct TaskStateInputRow {
    pub run_id: Uuid,
    pub state_name: String,
    pub input_revision_id: Option<Uuid>,
}

#[derive(FromRow)]
pub(crate) struct ExpiredLeaseRow {
    pub id: Uuid,
    pub run_id: Uuid,
    pub idempotency_policy: String,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub attempt_started_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
pub(crate) struct DueTaskRow {
    pub id: Uuid,
    pub run_id: Uuid,
}

#[derive(FromRow)]
pub(crate) struct ExpiredApprovalRow {
    pub id: Uuid,
    pub run_id: Uuid,
    pub task_id: Uuid,
}

#[derive(FromRow)]
pub(crate) struct TaskRow {
    id: Uuid,
    run_id: Uuid,
    state_name: String,
    visit_index: i32,
    status: String,
    idempotency_policy: String,
    input_revision_id: Option<Uuid>,
    output_revision_id: Option<Uuid>,
    input_json: serde_json::Value,
    output_json: Option<serde_json::Value>,
    lease_owner: Option<String>,
    lease_epoch: i64,
    lease_expires_at: Option<DateTime<Utc>>,
    next_run_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TaskRow {
    pub(crate) fn into_domain(self) -> Result<WorkflowTask, SharedStoreError> {
        let status = TaskStatus::from_str(self.status.as_str())?;
        let idempotency_policy = IdempotencyPolicy::from_str(self.idempotency_policy.as_str())?;
        let lease_owner = self
            .lease_owner
            .as_deref()
            .map(WorkerId::parse)
            .transpose()?;
        Ok(WorkflowTask {
            id: TaskId::from_uuid(self.id),
            run_id: RunId::from_uuid(self.run_id),
            state_name: StateName::parse(&self.state_name)?,
            visit_index: u32::try_from(self.visit_index)
                .ok()
                .filter(|v| *v != 0)
                .ok_or_else(|| SharedStoreError::Decode {
                    entity: "workflow_task",
                    message: format!("invalid visit_index: {}", self.visit_index),
                    source: None,
                })?,
            status,
            idempotency_policy,
            input_revision_id: self.input_revision_id.map(RevisionId::from_uuid),
            output_revision_id: self.output_revision_id.map(RevisionId::from_uuid),
            input_json: self.input_json,
            output_json: self.output_json,
            lease_owner,
            lease_epoch: LeaseEpoch::from_i64(self.lease_epoch),
            lease_expires_at: self.lease_expires_at,
            next_run_at: self.next_run_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct RevisionRow {
    id: Uuid,
    run_id: Uuid,
    repo_url: String,
    base_commit_sha: String,
    revision_ref: String,
    parent_revision_id: Option<Uuid>,
    created_by_task_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

impl RevisionRow {
    pub(crate) fn into_domain(self) -> Result<WorkspaceRevision, SharedStoreError> {
        Ok(WorkspaceRevision {
            id: RevisionId::from_uuid(self.id),
            run_id: RunId::from_uuid(self.run_id),
            repo_url: self.repo_url,
            base_commit_sha: CommitSha::parse(&self.base_commit_sha)?,
            revision_ref: self.revision_ref,
            parent_revision_id: self.parent_revision_id.map(RevisionId::from_uuid),
            created_by_task_id: self.created_by_task_id.map(TaskId::from_uuid),
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct ApprovalRow {
    id: Uuid,
    run_id: Uuid,
    task_id: Uuid,
    plan_artifact_id: Uuid,
    plan_sha256: String,
    base_commit_sha: String,
    workflow_sha256: String,
    prompt: String,
    status: String,
    reviewer: Option<String>,
    feedback: Option<String>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
}

impl ApprovalRow {
    pub(crate) fn into_domain(self) -> Result<ApprovalRequest, SharedStoreError> {
        let status = ApprovalStatus::from_str(self.status.as_str())?;
        Ok(ApprovalRequest {
            id: ApprovalId::from_uuid(self.id),
            run_id: RunId::from_uuid(self.run_id),
            task_id: TaskId::from_uuid(self.task_id),
            binding: ApprovalBinding {
                plan_artifact_id: ArtifactId::from_uuid(self.plan_artifact_id),
                plan_sha256: Sha256Hex::parse(&self.plan_sha256)?,
                base_commit_sha: CommitSha::parse(&self.base_commit_sha)?,
                workflow_sha256: Sha256Hex::parse(&self.workflow_sha256)?,
            },
            prompt: self.prompt,
            status,
            reviewer: self.reviewer,
            feedback: self.feedback,
            created_at: self.created_at,
            expires_at: self.expires_at,
            resolved_at: self.resolved_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct EventRow {
    seq: i64,
    run_id: Uuid,
    task_id: Option<Uuid>,
    event_type: String,
    payload_json: serde_json::Value,
    created_at: DateTime<Utc>,
}

impl EventRow {
    pub(crate) fn into_domain(self) -> Result<RunEvent, SharedStoreError> {
        let event_type =
            RunEventKind::parse(&self.event_type).ok_or_else(|| SharedStoreError::Decode {
                entity: "run_event",
                message: format!("unknown event_type: {}", self.event_type),
                source: None,
            })?;
        Ok(RunEvent {
            seq: self.seq,
            run_id: RunId::from_uuid(self.run_id),
            task_id: self.task_id.map(TaskId::from_uuid),
            event_type,
            payload_json: self.payload_json,
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct ArtifactRow {
    id: Uuid,
    run_id: Uuid,
    task_id: Uuid,
    logical_path: String,
    content_type: String,
    sha256: String,
    body: Vec<u8>,
    created_at: DateTime<Utc>,
}

impl ArtifactRow {
    pub(crate) fn into_domain(self) -> Result<Artifact, SharedStoreError> {
        Ok(Artifact {
            id: ArtifactId::from_uuid(self.id),
            run_id: RunId::from_uuid(self.run_id),
            task_id: TaskId::from_uuid(self.task_id),
            logical_path: RelativeArtifactPath::parse(&self.logical_path)?,
            content_type: self.content_type,
            sha256: Sha256Hex::parse(&self.sha256)?,
            body: self.body,
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct ArtifactSliceRow {
    run_id: Uuid,
    task_id: Uuid,
    logical_path: String,
    sha256: String,
    total_bytes: i32,
    body: Vec<u8>,
}

impl ArtifactSliceRow {
    pub(crate) fn into_domain(self) -> Result<ArtifactSlice, SharedStoreError> {
        Ok(ArtifactSlice {
            run_id: RunId::from_uuid(self.run_id),
            task_id: TaskId::from_uuid(self.task_id),
            logical_path: RelativeArtifactPath::parse(&self.logical_path)?,
            sha256: Sha256Hex::parse(&self.sha256)?,
            total_bytes: u64::try_from(self.total_bytes).unwrap_or(0), // octet_length is INT4
            body: self.body,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct ArtifactSummaryRow {
    id: Uuid,
    run_id: Uuid,
    task_id: Uuid,
    logical_path: String,
    content_type: String,
    sha256: String,
    size_bytes: i32,
    created_at: DateTime<Utc>,
}

impl ArtifactSummaryRow {
    pub(crate) fn into_domain(self) -> Result<ArtifactSummary, SharedStoreError> {
        let size_bytes = u64::try_from(self.size_bytes).map_err(|_| SharedStoreError::Decode {
            entity: "artifact_summary",
            message: format!("negative artifact size_bytes: {}", self.size_bytes),
            source: None,
        })?;
        Ok(ArtifactSummary {
            id: ArtifactId::from_uuid(self.id),
            run_id: RunId::from_uuid(self.run_id),
            task_id: TaskId::from_uuid(self.task_id),
            logical_path: RelativeArtifactPath::parse(&self.logical_path)?,
            content_type: self.content_type,
            sha256: Sha256Hex::parse(&self.sha256)?,
            size_bytes,
            created_at: self.created_at,
        })
    }
}

#[cfg(test)]
mod tests;
