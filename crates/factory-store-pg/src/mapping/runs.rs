//! Row types and status encoding/decoding for workflow runs.

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::ids::{
    ApprovalId, CommitSha, RepositoryId, RunId, Sha256Hex, WorkItemId, WorkflowId,
};
use factory_core::intake::RunWorkOrigin;
use factory_core::model::{
    CostUsd, InlineWorkflowSnapshot, RunLimits, RunStatus, RunSummary, WorkflowRun,
};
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
pub(crate) struct RunBudgetsRow {
    pub limits_json: serde_json::Value,
    pub active_seconds: i64,
    pub cost_usd: i64,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_run_status_rejects_unknown_and_missing_approval_id() {
        assert!(matches!(
            decode_run_status("bogus", &serde_json::json!({})),
            Err(SharedStoreError::Decode {
                entity: "run_status",
                ..
            })
        ));
        assert!(matches!(
            decode_run_status("waiting_approval", &serde_json::json!({})),
            Err(SharedStoreError::Decode {
                entity: "run_status",
                ..
            })
        ));
    }

    #[test]
    fn negative_run_counters_are_decode_errors() {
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
            repository_id: None,
            environment_json: serde_json::json!({}),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            source_issue_json: None,
            change_request_url: None,
            base_commit_sha: "a".repeat(40),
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
                Err(SharedStoreError::Decode {
                    entity: "workflow_run",
                    ..
                })
            ));
        }
    }

    #[test]
    fn run_list_columns_cover_run_response_without_yaml() {
        // Every `RunResponse` field must be loadable from the list columns
        // (JSON names map to their `_json` columns, micros to `cost_usd`);
        // `workflow_yaml` must stay out of the list read (issue #550).
        let columns: Vec<&str> = RUN_LIST_COLUMNS.split(", ").collect();
        assert!(!columns.contains(&"workflow_yaml"));
        for column in [
            "id",
            "workflow_id",
            "workflow_revision",
            "workflow_name",
            "workflow_sha256",
            "repo_url",
            "repository_id",
            "requested_by",
            "work_item_id",
            "change_request_url",
            "base_commit_sha",
            "prompt",
            "verify_command_json",
            "status",
            "limits_json",
            "transitions_count",
            "active_seconds",
            "cost_usd",
            "created_at",
            "updated_at",
            "wall_clock_deadline_at",
        ] {
            assert!(columns.contains(&column), "missing list column {column}");
        }

        let now = Utc::now();
        let row = RunListRow {
            id: Uuid::new_v4(),
            tenant_id: Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "w".to_owned(),
            workflow_sha256: "a".repeat(64),
            repo_url: "https://example.com/r.git".to_owned(),
            repository_id: None,
            environment_json: serde_json::json!({}),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            source_issue_json: None,
            change_request_url: None,
            base_commit_sha: "a".repeat(40),
            prompt: String::new(),
            verify_command_json: serde_json::json!([]),
            status: "pending".to_owned(),
            status_detail_json: serde_json::json!({}),
            limits_json: serde_json::to_value(RunLimits::default()).unwrap(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: 0,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now,
        };
        let run = row.into_domain().unwrap();
        assert_eq!(run.workflow_yaml, "");
        assert_eq!(run.workflow_name, "w");
    }
}
