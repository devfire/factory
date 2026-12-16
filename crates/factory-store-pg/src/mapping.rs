use factory_core::error::StoreError;
use factory_core::ids::{
    ApprovalId, ArtifactId, LeaseEpoch, RelativeArtifactPath, RevisionId, RunId, Sha256Hex,
    StateName, TaskId, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalRequest, ApprovalStatus, Artifact, ArtifactSummary, IdempotencyPolicy,
    RunEvent, RunLimits, RunStatus, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::db::map_sqlx_err;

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
                .ok_or_else(|| StoreError::Backend {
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
        other => Err(StoreError::Backend {
            message: format!("unknown run status `{other}`"),
            source: None,
        }),
    }
}

pub(crate) fn row_to_run(row: &PgRow) -> Result<WorkflowRun, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let workflow_sha_str: String = row.try_get("workflow_sha256").map_err(map_sqlx_err)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_err)?;
    let detail_json: serde_json::Value = row.try_get("status_detail_json").map_err(map_sqlx_err)?;
    let limits_json: serde_json::Value = row.try_get("limits_json").map_err(map_sqlx_err)?;
    let verify_json: serde_json::Value =
        row.try_get("verify_command_json").map_err(map_sqlx_err)?;
    let transitions_i32: i32 = row.try_get("transitions_count").map_err(map_sqlx_err)?;
    let active_i64: i64 = row.try_get("active_seconds").map_err(map_sqlx_err)?;

    let limits: RunLimits =
        serde_json::from_value(limits_json).map_err(|e| StoreError::Backend {
            message: format!("invalid limits_json: {e}"),
            source: Some(Box::new(e)),
        })?;
    let verify_command: Vec<String> =
        serde_json::from_value(verify_json).map_err(|e| StoreError::Backend {
            message: format!("invalid verify_command_json: {e}"),
            source: Some(Box::new(e)),
        })?;

    Ok(WorkflowRun {
        id: RunId::from_uuid(id),
        workflow_name: row.try_get("workflow_name").map_err(map_sqlx_err)?,
        workflow_yaml: row.try_get("workflow_yaml").map_err(map_sqlx_err)?,
        workflow_sha256: Sha256Hex::parse(&workflow_sha_str)?,
        repo_url: row.try_get("repo_url").map_err(map_sqlx_err)?,
        base_commit_sha: row.try_get("base_commit_sha").map_err(map_sqlx_err)?,
        prompt: row.try_get("prompt").map_err(map_sqlx_err)?,
        verify_command,
        model: row.try_get("model").map_err(map_sqlx_err)?,
        status: decode_run_status(&status_str, &detail_json)?,
        limits,
        transitions_count: u32::try_from(transitions_i32).unwrap_or(0),
        active_seconds: u64::try_from(active_i64).unwrap_or(0),
        cost_usd: row.try_get("cost_usd").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_err)?,
        wall_clock_deadline_at: row
            .try_get("wall_clock_deadline_at")
            .map_err(map_sqlx_err)?,
    })
}

pub(crate) fn row_to_task(row: &PgRow) -> Result<WorkflowTask, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_id: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let state_str: String = row.try_get("state_name").map_err(map_sqlx_err)?;
    let visit_i32: i32 = row.try_get("visit_index").map_err(map_sqlx_err)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_err)?;
    let policy_str: String = row.try_get("idempotency_policy").map_err(map_sqlx_err)?;
    let input_rev: Option<Uuid> = row.try_get("input_revision_id").map_err(map_sqlx_err)?;
    let output_rev: Option<Uuid> = row.try_get("output_revision_id").map_err(map_sqlx_err)?;
    let lease_owner_raw: Option<String> = row.try_get("lease_owner").map_err(map_sqlx_err)?;
    let lease_epoch_i64: i64 = row.try_get("lease_epoch").map_err(map_sqlx_err)?;

    let status = TaskStatus::from_db_str(&status_str).ok_or_else(|| StoreError::Backend {
        message: format!("unknown task status `{status_str}`"),
        source: None,
    })?;
    let idempotency_policy = match policy_str.as_str() {
        "safe_to_repeat" => IdempotencyPolicy::SafeToRepeat,
        "requires_reconciliation" => IdempotencyPolicy::RequiresReconciliation,
        other => {
            return Err(StoreError::Backend {
                message: format!("unknown idempotency_policy `{other}`"),
                source: None,
            });
        }
    };
    let lease_owner = match lease_owner_raw {
        Some(raw) => Some(WorkerId::parse(&raw)?),
        None => None,
    };

    Ok(WorkflowTask {
        id: TaskId::from_uuid(id),
        run_id: RunId::from_uuid(run_id),
        state_name: StateName::parse(&state_str)?,
        visit_index: u32::try_from(visit_i32).unwrap_or(1),
        status,
        idempotency_policy,
        input_revision_id: input_rev.map(RevisionId::from_uuid),
        output_revision_id: output_rev.map(RevisionId::from_uuid),
        input_json: row.try_get("input_json").map_err(map_sqlx_err)?,
        output_json: row.try_get("output_json").map_err(map_sqlx_err)?,
        lease_owner,
        lease_epoch: LeaseEpoch::from_i64(lease_epoch_i64),
        lease_expires_at: row.try_get("lease_expires_at").map_err(map_sqlx_err)?,
        next_run_at: row.try_get("next_run_at").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_err)?,
    })
}

pub(crate) fn row_to_revision(row: &PgRow) -> Result<WorkspaceRevision, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_id: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let parent_id: Option<Uuid> = row.try_get("parent_revision_id").map_err(map_sqlx_err)?;
    let created_by: Option<Uuid> = row.try_get("created_by_task_id").map_err(map_sqlx_err)?;
    Ok(WorkspaceRevision {
        id: RevisionId::from_uuid(id),
        run_id: RunId::from_uuid(run_id),
        repo_url: row.try_get("repo_url").map_err(map_sqlx_err)?,
        base_commit_sha: row.try_get("base_commit_sha").map_err(map_sqlx_err)?,
        revision_ref: row.try_get("revision_ref").map_err(map_sqlx_err)?,
        parent_revision_id: parent_id.map(RevisionId::from_uuid),
        created_by_task_id: created_by.map(TaskId::from_uuid),
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

pub(crate) fn row_to_approval(row: &PgRow) -> Result<ApprovalRequest, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_id: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let task_id: Uuid = row.try_get("task_id").map_err(map_sqlx_err)?;
    let plan_artifact_id: Uuid = row.try_get("plan_artifact_id").map_err(map_sqlx_err)?;
    let plan_sha: String = row.try_get("plan_sha256").map_err(map_sqlx_err)?;
    let wf_sha: String = row.try_get("workflow_sha256").map_err(map_sqlx_err)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_err)?;

    let status = ApprovalStatus::from_db_str(&status_str).ok_or_else(|| StoreError::Backend {
        message: format!("unknown approval status `{status_str}`"),
        source: None,
    })?;

    Ok(ApprovalRequest {
        id: ApprovalId::from_uuid(id),
        run_id: RunId::from_uuid(run_id),
        task_id: TaskId::from_uuid(task_id),
        binding: ApprovalBinding {
            plan_artifact_id: ArtifactId::from_uuid(plan_artifact_id),
            plan_sha256: Sha256Hex::parse(&plan_sha)?,
            base_commit_sha: row.try_get("base_commit_sha").map_err(map_sqlx_err)?,
            workflow_sha256: Sha256Hex::parse(&wf_sha)?,
        },
        prompt: row.try_get("prompt").map_err(map_sqlx_err)?,
        status,
        reviewer: row.try_get("reviewer").map_err(map_sqlx_err)?,
        feedback: row.try_get("feedback").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        expires_at: row.try_get("expires_at").map_err(map_sqlx_err)?,
        resolved_at: row.try_get("resolved_at").map_err(map_sqlx_err)?,
    })
}

pub(crate) fn row_to_event(row: &PgRow) -> Result<RunEvent, StoreError> {
    let run_uuid: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let task_uuid: Option<Uuid> = row.try_get("task_id").map_err(map_sqlx_err)?;
    Ok(RunEvent {
        seq: row.try_get("seq").map_err(map_sqlx_err)?,
        run_id: RunId::from_uuid(run_uuid),
        task_id: task_uuid.map(TaskId::from_uuid),
        event_type: row.try_get("event_type").map_err(map_sqlx_err)?,
        payload_json: row.try_get("payload_json").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

pub(crate) fn row_to_artifact(row: &PgRow) -> Result<Artifact, StoreError> {
    let id_uuid: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_uuid: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let task_uuid: Uuid = row.try_get("task_id").map_err(map_sqlx_err)?;
    let path_str: String = row.try_get("logical_path").map_err(map_sqlx_err)?;
    let sha_str: String = row.try_get("sha256").map_err(map_sqlx_err)?;
    Ok(Artifact {
        id: ArtifactId::from_uuid(id_uuid),
        run_id: RunId::from_uuid(run_uuid),
        task_id: TaskId::from_uuid(task_uuid),
        logical_path: RelativeArtifactPath::parse(&path_str)?,
        content_type: row.try_get("content_type").map_err(map_sqlx_err)?,
        sha256: Sha256Hex::parse(&sha_str)?,
        body: row.try_get("body").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

pub(crate) fn row_to_artifact_summary(row: &PgRow) -> Result<ArtifactSummary, StoreError> {
    let id_uuid: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_uuid: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let task_uuid: Uuid = row.try_get("task_id").map_err(map_sqlx_err)?;
    let path_str: String = row.try_get("logical_path").map_err(map_sqlx_err)?;
    let sha_str: String = row.try_get("sha256").map_err(map_sqlx_err)?;
    let size_i32: i32 = row.try_get("size_bytes").map_err(map_sqlx_err)?;
    let size_bytes = u64::try_from(size_i32).map_err(|_| StoreError::Backend {
        message: format!("negative artifact size_bytes: {size_i32}"),
        source: None,
    })?;
    Ok(ArtifactSummary {
        id: ArtifactId::from_uuid(id_uuid),
        run_id: RunId::from_uuid(run_uuid),
        task_id: TaskId::from_uuid(task_uuid),
        logical_path: RelativeArtifactPath::parse(&path_str)?,
        content_type: row.try_get("content_type").map_err(map_sqlx_err)?,
        sha256: Sha256Hex::parse(&sha_str)?,
        size_bytes,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(decode_run_status("bogus", &serde_json::json!({})).is_err());
        assert!(decode_run_status("waiting_approval", &serde_json::json!({})).is_err());
    }
}
