use std::str::FromStr;

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::ids::{
    ApprovalId, ArtifactId, CommitSha, LeaseEpoch, RelativeArtifactPath, RepositoryId, RevisionId,
    RunId, Sha256Hex, StateName, TaskId, WorkItemId, WorkerId, WorkflowId,
};
use factory_core::intake::RunWorkOrigin;
use factory_core::model::{
    ApprovalBinding, ApprovalRequest, ApprovalStatus, Artifact, ArtifactSummary, CostUsd,
    IdempotencyPolicy, InlineWorkflowSnapshot, RunEvent, RunEventKind, RunLimits, RunStatus,
    RunSummary, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use factory_core::ports::ArtifactSlice;
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::decode_json;

pub(crate) fn encode_run_status(status: &RunStatus) -> (&'static str, serde_json::Value) {
    match status {
        RunStatus::Pending => ("pending", serde_json::json!({})),
        RunStatus::Running => ("running", serde_json::json!({})),
        RunStatus::WaitingApproval { approval_id } => (
            "waiting_approval",
            serde_json::json!({ "approval_id": approval_id }),
        ),
        RunStatus::Succeeded => ("succeeded", serde_json::json!({})),
        RunStatus::Failed {
            error_code,
            message,
        } => (
            "failed",
            serde_json::json!({ "error_code": error_code, "message": message }),
        ),
        RunStatus::Cancelled => ("cancelled", serde_json::json!({})),
        RunStatus::TimedOut => ("timed_out", serde_json::json!({})),
    }
}

pub(crate) fn decode_run_status(
    status: &str,
    detail: &serde_json::Value,
) -> Result<RunStatus, SharedStoreError> {
    match status {
        "pending" => Ok(RunStatus::Pending),
        "running" => Ok(RunStatus::Running),
        "waiting_approval" => {
            let approval_id = detail
                .get("approval_id")
                .and_then(|v| serde_json::from_value::<ApprovalId>(v.clone()).ok())
                .ok_or_else(|| SharedStoreError::Decode {
                    entity: "run_status",
                    message: "waiting_approval row missing approval_id in status_detail_json"
                        .to_owned(),
                    source: None,
                })?;
            Ok(RunStatus::WaitingApproval { approval_id })
        }
        "succeeded" => Ok(RunStatus::Succeeded),
        "failed" => {
            let error_code = detail
                .get("error_code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let message = detail
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            Ok(RunStatus::Failed {
                error_code,
                message,
            })
        }
        "cancelled" => Ok(RunStatus::Cancelled),
        "timed_out" => Ok(RunStatus::TimedOut),
        other => Err(SharedStoreError::Decode {
            entity: "run_status",
            message: format!("unknown run status `{other}`"),
            source: None,
        }),
    }
}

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
pub(crate) struct RunBudgetsRow {
    pub limits_json: serde_json::Value,
    pub active_seconds: i64,
    pub cost_usd: i64,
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
pub(crate) struct RunRow {
    id: Uuid,
    tenant_id: Uuid,
    workflow_id: Option<Uuid>,
    workflow_revision: Option<i32>,
    workflow_name: String,
    workflow_yaml: String,
    workflow_sha256: String,
    repo_url: String,
    repository_id: Option<Uuid>,
    environment_json: serde_json::Value,
    requested_by: String,
    work_item_id: Option<Uuid>,
    source_issue_json: Option<serde_json::Value>,
    change_request_url: Option<String>,
    base_commit_sha: String,
    prompt: String,
    verify_command_json: serde_json::Value,
    status: String,
    status_detail_json: serde_json::Value,
    limits_json: serde_json::Value,
    transitions_count: i32,
    active_seconds: i64,
    cost_usd: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    wall_clock_deadline_at: DateTime<Utc>,
}

impl RunRow {
    pub(crate) fn into_domain(self) -> Result<WorkflowRun, SharedStoreError> {
        let r = self;
        let limits: RunLimits = decode_json(r.limits_json, "workflow_run", "limits_json")?;
        let verify_command: Vec<String> =
            decode_json(r.verify_command_json, "workflow_run", "verify_command_json")?;
        let workflow_revision = r
            .workflow_revision
            .map(|rev| {
                if rev < 1 {
                    return Err(SharedStoreError::Decode {
                        entity: "workflow_run",
                        message: format!("invalid workflow_revision: {rev}"),
                        source: None,
                    });
                }
                u32::try_from(rev).map_err(|_| SharedStoreError::Decode {
                    entity: "workflow_run",
                    message: format!("invalid workflow_revision: {rev}"),
                    source: None,
                })
            })
            .transpose()?;
        Ok(WorkflowRun {
            id: RunId::from_uuid(r.id),
            tenant_id: r.tenant_id,
            workflow_id: r.workflow_id.map(WorkflowId::from_uuid),
            workflow_revision,
            workflow_name: r.workflow_name,
            workflow_yaml: r.workflow_yaml,
            workflow_sha256: Sha256Hex::parse(&r.workflow_sha256)?,
            repo_url: r.repo_url,
            repository_id: r.repository_id.map(RepositoryId::from_uuid),
            environment: decode_json(r.environment_json, "workflow_run", "environment_json")?,
            requested_by: r.requested_by,
            work_item_id: r.work_item_id.map(WorkItemId::from_uuid),
            origin: r
                .source_issue_json
                .map(|val| decode_json::<RunWorkOrigin>(val, "workflow_run", "source_issue_json"))
                .transpose()?,
            change_request_url: r.change_request_url,
            base_commit_sha: CommitSha::parse(&r.base_commit_sha)?,
            prompt: r.prompt,
            verify_command,
            status: decode_run_status(&r.status, &r.status_detail_json)?,
            limits,
            transitions_count: decode_transitions_count(r.transitions_count)?,
            active_seconds: u64::try_from(r.active_seconds).map_err(|_| {
                SharedStoreError::Decode {
                    entity: "workflow_run",
                    message: format!("negative active_seconds: {}", r.active_seconds),
                    source: None,
                }
            })?,
            cost_usd: CostUsd::try_from_micros(r.cost_usd)?,
            created_at: r.created_at,
            updated_at: r.updated_at,
            wall_clock_deadline_at: r.wall_clock_deadline_at,
        })
    }
}

fn decode_transitions_count(raw: i32) -> Result<u32, SharedStoreError> {
    u32::try_from(raw).map_err(|_| SharedStoreError::Decode {
        entity: "workflow_run",
        message: format!("negative transitions_count: {raw}"),
        source: None,
    })
}

/// The [`RunRow`] columns a run list shows: every column except
/// `workflow_yaml`, which no list consumer reads (`RunResponse` does
/// not contain it) but which can be 64 KiB per row.
pub(crate) const RUN_LIST_COLUMNS: &str = "id, tenant_id, workflow_id, workflow_revision, \
    workflow_name, workflow_sha256, repo_url, repository_id, environment_json, requested_by, \
    work_item_id, source_issue_json, change_request_url, base_commit_sha, prompt, \
    verify_command_json, status, status_detail_json, limits_json, transitions_count, \
    active_seconds, cost_usd, created_at, updated_at, wall_clock_deadline_at";

/// A run-list row, selected with [`RUN_LIST_COLUMNS`]. The domain run
/// carries an empty `workflow_yaml`: list consumers never read it, and
/// callers that need the definition use the single-run read.
#[derive(FromRow)]
pub(crate) struct RunListRow {
    id: Uuid,
    tenant_id: Uuid,
    workflow_id: Option<Uuid>,
    workflow_revision: Option<i32>,
    workflow_name: String,
    workflow_sha256: String,
    repo_url: String,
    repository_id: Option<Uuid>,
    environment_json: serde_json::Value,
    requested_by: String,
    work_item_id: Option<Uuid>,
    source_issue_json: Option<serde_json::Value>,
    change_request_url: Option<String>,
    base_commit_sha: String,
    prompt: String,
    verify_command_json: serde_json::Value,
    status: String,
    status_detail_json: serde_json::Value,
    limits_json: serde_json::Value,
    transitions_count: i32,
    active_seconds: i64,
    cost_usd: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    wall_clock_deadline_at: DateTime<Utc>,
}

impl RunListRow {
    pub(crate) fn into_domain(self) -> Result<WorkflowRun, SharedStoreError> {
        let r = self;
        RunRow {
            id: r.id,
            tenant_id: r.tenant_id,
            workflow_id: r.workflow_id,
            workflow_revision: r.workflow_revision,
            workflow_name: r.workflow_name,
            workflow_yaml: String::new(),
            workflow_sha256: r.workflow_sha256,
            repo_url: r.repo_url,
            repository_id: r.repository_id,
            environment_json: r.environment_json,
            requested_by: r.requested_by,
            work_item_id: r.work_item_id,
            source_issue_json: r.source_issue_json,
            change_request_url: r.change_request_url,
            base_commit_sha: r.base_commit_sha,
            prompt: r.prompt,
            verify_command_json: r.verify_command_json,
            status: r.status,
            status_detail_json: r.status_detail_json,
            limits_json: r.limits_json,
            transitions_count: r.transitions_count,
            active_seconds: r.active_seconds,
            cost_usd: r.cost_usd,
            created_at: r.created_at,
            updated_at: r.updated_at,
            wall_clock_deadline_at: r.wall_clock_deadline_at,
        }
        .into_domain()
    }
}

/// A run-list row; select it with [`run_summary_query!`].
#[derive(FromRow)]
pub(crate) struct RunSummaryRow {
    id: Uuid,
    workflow_id: Option<Uuid>,
    workflow_name: String,
    workflow_sha256: String,
    status: String,
    status_detail_json: serde_json::Value,
    transitions_count: i32,
    cost_usd: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// The [`RunSummaryRow`] columns of `workflow_runs`, followed by `$rest`.
macro_rules! run_summary_query {
    ($rest:literal) => {
        concat!(
            "SELECT id, workflow_id, workflow_name, workflow_sha256, status, status_detail_json, \
             transitions_count, cost_usd, created_at, updated_at FROM workflow_runs ",
            $rest
        )
    };
}
pub(crate) use run_summary_query;

impl RunSummaryRow {
    pub(crate) fn into_domain(self) -> Result<RunSummary, SharedStoreError> {
        Ok(RunSummary {
            id: RunId::from_uuid(self.id),
            workflow_id: self.workflow_id.map(WorkflowId::from_uuid),
            workflow_name: self.workflow_name,
            workflow_sha256: Sha256Hex::parse(&self.workflow_sha256)?,
            status: decode_run_status(&self.status, &self.status_detail_json)?,
            transitions_count: decode_transitions_count(self.transitions_count)?,
            cost_usd: CostUsd::try_from_micros(self.cost_usd)?,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// One [`InlineWorkflowSnapshot`] aggregate row.
#[derive(FromRow)]
pub(crate) struct InlineSnapshotRow {
    workflow_sha256: String,
    workflow_name: String,
    runs_count: i64,
    latest_run_at: DateTime<Utc>,
}

impl InlineSnapshotRow {
    pub(crate) fn into_domain(self) -> Result<InlineWorkflowSnapshot, SharedStoreError> {
        Ok(InlineWorkflowSnapshot {
            workflow_sha256: Sha256Hex::parse(&self.workflow_sha256)?,
            workflow_name: self.workflow_name,
            runs_count: u64::try_from(self.runs_count).unwrap_or(0),
            latest_run_at: self.latest_run_at,
        })
    }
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
