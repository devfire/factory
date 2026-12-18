use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{
    ApprovalId, ArtifactId, LeaseEpoch, RelativeArtifactPath, RevisionId, RunId, Sha256Hex,
    StateName, TaskId, WorkerId, WorkflowId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalRequest, ApprovalStatus, Artifact, ArtifactSummary, CostUsd,
    IdempotencyPolicy, RunEvent, RunLimits, RunStatus, TaskStatus, WorkflowRun, WorkflowTask,
    WorkspaceRevision,
};
use sqlx::FromRow;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::db::map_row_decode_err;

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
) -> Result<RunStatus, StoreError> {
    match status {
        "pending" => Ok(RunStatus::Pending),
        "running" => Ok(RunStatus::Running),
        "waiting_approval" => {
            let approval_id = detail
                .get("approval_id")
                .and_then(|v| serde_json::from_value::<ApprovalId>(v.clone()).ok())
                .ok_or_else(|| StoreError::Decode {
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
        other => Err(StoreError::Decode {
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
struct RunRow {
    id: Uuid,
    tenant_id: Uuid,
    workflow_id: Option<Uuid>,
    workflow_revision: Option<i32>,
    workflow_name: String,
    workflow_yaml: String,
    workflow_sha256: String,
    repo_url: String,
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
    fn into_domain(self) -> Result<WorkflowRun, StoreError> {
        let r = self;
        let limits: RunLimits =
            serde_json::from_value(r.limits_json).map_err(|e| StoreError::Decode {
                entity: "workflow_run",
                message: format!("invalid limits_json: {e}"),
                source: Some(Box::new(e)),
            })?;
        let verify_command: Vec<String> =
            serde_json::from_value(r.verify_command_json).map_err(|e| StoreError::Decode {
                entity: "workflow_run",
                message: format!("invalid verify_command_json: {e}"),
                source: Some(Box::new(e)),
            })?;
        let workflow_revision = r
            .workflow_revision
            .map(|rev| {
                if rev < 1 {
                    return Err(StoreError::Decode {
                        entity: "workflow_run",
                        message: format!("invalid workflow_revision: {rev}"),
                        source: None,
                    });
                }
                u32::try_from(rev).map_err(|_| StoreError::Decode {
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
            base_commit_sha: r.base_commit_sha,
            prompt: r.prompt,
            verify_command,
            status: decode_run_status(&r.status, &r.status_detail_json)?,
            limits,
            transitions_count: u32::try_from(r.transitions_count).map_err(|_| {
                StoreError::Decode {
                    entity: "workflow_run",
                    message: format!("negative transitions_count: {}", r.transitions_count),
                    source: None,
                }
            })?,
            active_seconds: u64::try_from(r.active_seconds).map_err(|_| StoreError::Decode {
                entity: "workflow_run",
                message: format!("negative active_seconds: {}", r.active_seconds),
                source: None,
            })?,
            cost_usd: CostUsd::try_from_micros(r.cost_usd)?,
            created_at: r.created_at,
            updated_at: r.updated_at,
            wall_clock_deadline_at: r.wall_clock_deadline_at,
        })
    }
}

pub(crate) fn row_to_run(row: &PgRow) -> Result<WorkflowRun, StoreError> {
    RunRow::from_row(row)
        .map_err(map_row_decode_err("workflow_run"))?
        .into_domain()
}

#[derive(FromRow)]
struct TaskRow {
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
    fn into_domain(self) -> Result<WorkflowTask, StoreError> {
        let status = TaskStatus::try_from(self.status.as_str())?;
        let idempotency_policy = IdempotencyPolicy::try_from(self.idempotency_policy.as_str())?;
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
                .ok_or_else(|| StoreError::Decode {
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

pub(crate) fn row_to_task(row: &PgRow) -> Result<WorkflowTask, StoreError> {
    TaskRow::from_row(row)
        .map_err(map_row_decode_err("workflow_task"))?
        .into_domain()
}

#[derive(FromRow)]
struct RevisionRow {
    id: Uuid,
    run_id: Uuid,
    repo_url: String,
    base_commit_sha: String,
    revision_ref: String,
    parent_revision_id: Option<Uuid>,
    created_by_task_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

pub(crate) fn row_to_revision(row: &PgRow) -> Result<WorkspaceRevision, StoreError> {
    let r = RevisionRow::from_row(row).map_err(map_row_decode_err("workspace_revision"))?;
    Ok(WorkspaceRevision {
        id: RevisionId::from_uuid(r.id),
        run_id: RunId::from_uuid(r.run_id),
        repo_url: r.repo_url,
        base_commit_sha: r.base_commit_sha,
        revision_ref: r.revision_ref,
        parent_revision_id: r.parent_revision_id.map(RevisionId::from_uuid),
        created_by_task_id: r.created_by_task_id.map(TaskId::from_uuid),
        created_at: r.created_at,
    })
}

#[derive(FromRow)]
struct ApprovalRow {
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

pub(crate) fn row_to_approval(row: &PgRow) -> Result<ApprovalRequest, StoreError> {
    let r = ApprovalRow::from_row(row).map_err(map_row_decode_err("approval_request"))?;
    let status = ApprovalStatus::try_from(r.status.as_str())?;
    Ok(ApprovalRequest {
        id: ApprovalId::from_uuid(r.id),
        run_id: RunId::from_uuid(r.run_id),
        task_id: TaskId::from_uuid(r.task_id),
        binding: ApprovalBinding {
            plan_artifact_id: ArtifactId::from_uuid(r.plan_artifact_id),
            plan_sha256: Sha256Hex::parse(&r.plan_sha256)?,
            base_commit_sha: r.base_commit_sha,
            workflow_sha256: Sha256Hex::parse(&r.workflow_sha256)?,
        },
        prompt: r.prompt,
        status,
        reviewer: r.reviewer,
        feedback: r.feedback,
        created_at: r.created_at,
        expires_at: r.expires_at,
        resolved_at: r.resolved_at,
    })
}

#[derive(FromRow)]
struct EventRow {
    seq: i64,
    run_id: Uuid,
    task_id: Option<Uuid>,
    event_type: String,
    payload_json: serde_json::Value,
    created_at: DateTime<Utc>,
}

pub(crate) fn row_to_event(row: &PgRow) -> Result<RunEvent, StoreError> {
    let r = EventRow::from_row(row).map_err(map_row_decode_err("run_event"))?;
    Ok(RunEvent {
        seq: r.seq,
        run_id: RunId::from_uuid(r.run_id),
        task_id: r.task_id.map(TaskId::from_uuid),
        event_type: r.event_type,
        payload_json: r.payload_json,
        created_at: r.created_at,
    })
}

#[derive(FromRow)]
struct ArtifactRow {
    id: Uuid,
    run_id: Uuid,
    task_id: Uuid,
    logical_path: String,
    content_type: String,
    sha256: String,
    body: Vec<u8>,
    created_at: DateTime<Utc>,
}

pub(crate) fn row_to_artifact(row: &PgRow) -> Result<Artifact, StoreError> {
    let r = ArtifactRow::from_row(row).map_err(map_row_decode_err("artifact"))?;
    Ok(Artifact {
        id: ArtifactId::from_uuid(r.id),
        run_id: RunId::from_uuid(r.run_id),
        task_id: TaskId::from_uuid(r.task_id),
        logical_path: RelativeArtifactPath::parse(&r.logical_path)?,
        content_type: r.content_type,
        sha256: Sha256Hex::parse(&r.sha256)?,
        body: r.body,
        created_at: r.created_at,
    })
}

#[derive(FromRow)]
struct ArtifactSummaryRow {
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
    fn into_domain(self) -> Result<ArtifactSummary, StoreError> {
        let size_bytes = u64::try_from(self.size_bytes).map_err(|_| StoreError::Decode {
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

pub(crate) fn row_to_artifact_summary(row: &PgRow) -> Result<ArtifactSummary, StoreError> {
    ArtifactSummaryRow::from_row(row)
        .map_err(map_row_decode_err("artifact_summary"))?
        .into_domain()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::map_sqlx_err;

    #[test]
    fn run_status_roundtrips() {
        let approval_id = ApprovalId::new();
        let cases = [
            RunStatus::Pending,
            RunStatus::Running,
            RunStatus::WaitingApproval { approval_id },
            RunStatus::Succeeded,
            RunStatus::Failed {
                error_code: "BudgetExceeded".to_owned(),
                message: "too expensive".to_owned(),
            },
            RunStatus::Cancelled,
            RunStatus::TimedOut,
        ];
        for status in cases {
            let (tag, detail) = encode_run_status(&status);
            let decoded = decode_run_status(tag, &detail).expect("valid status");
            assert_eq!(decoded, status);
        }
    }

    #[test]
    fn decode_run_status_rejects_unknown_and_missing_approval_id() {
        assert!(matches!(
            decode_run_status("bogus", &serde_json::json!({})),
            Err(StoreError::Decode {
                entity: "run_status",
                ..
            })
        ));
        assert!(matches!(
            decode_run_status("waiting_approval", &serde_json::json!({})),
            Err(StoreError::Decode {
                entity: "run_status",
                ..
            })
        ));
    }

    #[test]
    fn decode_errors_surface_typed_store_error() {
        assert!(matches!(
            StoreError::from(TaskStatus::try_from("corrupt_status").unwrap_err()),
            StoreError::Decode {
                entity: "task_status",
                ..
            }
        ));
        assert!(matches!(
            StoreError::from(IdempotencyPolicy::try_from("bogus").unwrap_err()),
            StoreError::Decode {
                entity: "idempotency_policy",
                ..
            }
        ));
        assert!(matches!(
            StoreError::from(ApprovalStatus::try_from("bogus").unwrap_err()),
            StoreError::Decode {
                entity: "approval_status",
                ..
            }
        ));
        let bad_size = ArtifactSummaryRow {
            id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            task_id: Uuid::new_v4(),
            logical_path: "plan.md".to_owned(),
            content_type: "text/markdown".to_owned(),
            sha256: "a".repeat(64),
            size_bytes: -1,
            created_at: Utc::now(),
        };
        assert!(matches!(
            bad_size.into_domain(),
            Err(StoreError::Decode {
                entity: "artifact_summary",
                ..
            })
        ));
        let col_err = map_sqlx_err(sqlx::Error::ColumnNotFound("renamed_col".to_owned()));
        assert!(matches!(col_err, StoreError::Decode { .. }));
    }

    #[test]
    fn negative_counters_are_decode_errors() {
        let now = Utc::now();
        let run_row = |transitions_count: i32, active_seconds: i64| RunRow {
            id: Uuid::new_v4(),
            tenant_id: Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "w".to_owned(),
            workflow_yaml: "x".to_owned(),
            workflow_sha256: "a".repeat(64),
            repo_url: "https://example.com/r.git".to_owned(),
            base_commit_sha: "abc".to_owned(),
            prompt: String::new(),
            verify_command_json: serde_json::json!([]),
            status: "pending".to_owned(),
            status_detail_json: serde_json::json!({}),
            limits_json: serde_json::to_value(RunLimits::default()).unwrap(),
            transitions_count,
            active_seconds,
            cost_usd: 0,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now,
        };
        for row in [run_row(-1, 0), run_row(0, -1)] {
            assert!(matches!(
                row.into_domain(),
                Err(StoreError::Decode {
                    entity: "workflow_run",
                    ..
                })
            ));
        }
        let task_row = |visit_index: i32| TaskRow {
            id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            state_name: "s".to_owned(),
            visit_index,
            status: "ready".to_owned(),
            idempotency_policy: "safe_to_repeat".to_owned(),
            input_revision_id: None,
            output_revision_id: None,
            input_json: serde_json::json!({}),
            output_json: None,
            lease_owner: None,
            lease_epoch: 0,
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        for row in [task_row(0), task_row(-1)] {
            assert!(matches!(
                row.into_domain(),
                Err(StoreError::Decode {
                    entity: "workflow_task",
                    ..
                })
            ));
        }
    }
}
