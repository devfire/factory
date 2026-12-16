use factory_core::error::StoreError;
use factory_core::ids::{RevisionId, RunId};
use factory_core::model::{ApprovalRequest, RunEvent, WorkflowRun, WorkflowTask, WorkspaceRevision};
use factory_core::ports::MAX_EVENTS_PAGE_QUERY;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::mapping::{row_to_approval, row_to_event, row_to_revision, row_to_run, row_to_task};

impl PgStore {
    pub(crate) async fn get_run_impl(&self, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        let row = sqlx::query("SELECT * FROM workflow_runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(StoreError::RunNotFound(run_id))?;
        row_to_run(&row)
    }

    pub(crate) async fn list_runs_impl(&self, limit: u32) -> Result<Vec<WorkflowRun>, StoreError> {
        let limit_i64 = i64::from(limit.min(500));
        let rows = sqlx::query("SELECT * FROM workflow_runs ORDER BY created_at DESC LIMIT $1")
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_run).collect()
    }

    pub(crate) async fn list_tasks_impl(&self, run_id: RunId) -> Result<Vec<WorkflowTask>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM workflow_tasks WHERE run_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_task).collect()
    }

    pub(crate) async fn get_latest_approval_impl(
        &self,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        let row = sqlx::query(
            "SELECT * FROM approval_requests WHERE run_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(run_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.as_ref().map(row_to_approval).transpose()
    }

    pub(crate) async fn list_events_impl(
        &self,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        let limit_i64 = i64::from(limit.clamp(1, MAX_EVENTS_PAGE_QUERY));
        let rows = sqlx::query(
            "SELECT seq, run_id, task_id, event_type, payload_json, created_at \
             FROM run_events WHERE run_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3",
        )
        .bind(run_id.as_uuid())
        .bind(after_seq)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_event).collect()
    }

    pub(crate) async fn get_revision_impl(
        &self,
        revision_id: RevisionId,
    ) -> Result<WorkspaceRevision, StoreError> {
        let row = sqlx::query("SELECT * FROM workspace_revisions WHERE id = $1")
            .bind(revision_id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("revision {revision_id} not found"),
            })?;
        row_to_revision(&row)
    }
}
