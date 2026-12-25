use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{RevisionId, RunId, Sha256Hex, TaskId};
use factory_core::model::{
    ApprovalRequest, RunEvent, RunSummary, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use factory_core::ports::{MAX_EVENTS_PAGE_QUERY, MAX_RECENT_EVENTS_QUERY};

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::mapping::{
    ApprovalRow, EventRow, RevisionRow, RunRow, RunSummaryRow, TaskRow, run_summary_query,
};

impl PgStore {
    pub(crate) async fn get_run_impl(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<WorkflowRun, StoreError> {
        let row = sqlx::query_as::<_, RunRow>(
            "SELECT * FROM workflow_runs WHERE id = $1 AND tenant_id = $2",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::RunNotFound(run_id))?;
        row.into_domain()
    }

    pub(crate) async fn list_runs_impl(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError> {
        let limit_i64 = i64::from(limit.min(500));
        let rows = sqlx::query_as::<_, RunRow>(
            "SELECT * FROM workflow_runs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(auth.tenant_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(RunRow::into_domain).collect()
    }

    pub(crate) async fn list_run_summaries_impl(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<RunSummary>, StoreError> {
        let rows = sqlx::query_as::<_, RunSummaryRow>(run_summary_query!(
            "WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2"
        ))
        .bind(auth.tenant_id)
        .bind(i64::from(limit.min(500)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(RunSummaryRow::into_domain).collect()
    }

    pub(crate) async fn list_runs_by_workflow_sha_impl(
        &self,
        auth: &AuthContext,
        workflow_sha256: &Sha256Hex,
        limit: u32,
    ) -> Result<Vec<RunSummary>, StoreError> {
        let rows = sqlx::query_as::<_, RunSummaryRow>(run_summary_query!(
            "WHERE tenant_id = $1 AND workflow_sha256 = $2 ORDER BY created_at DESC LIMIT $3"
        ))
        .bind(auth.tenant_id)
        .bind(workflow_sha256.as_str())
        .bind(i64::from(limit.min(500)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(RunSummaryRow::into_domain).collect()
    }

    pub(crate) async fn count_distinct_inline_snapshot_shas_impl(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let limit_i64 = i64::from(limit.min(500));
        // Bounded subquery + COUNT(DISTINCT): only the sha column leaves
        // the DB, never workflow_yaml/prompt for up to 500 runs.
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(DISTINCT workflow_sha256) FROM (\
                 SELECT workflow_sha256 FROM workflow_runs \
                 WHERE tenant_id = $1 AND workflow_id IS NULL \
                 ORDER BY created_at DESC LIMIT $2) AS recent",
        )
        .bind(auth.tenant_id)
        .bind(limit_i64)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub(crate) async fn list_tasks_impl(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, StoreError> {
        let rows = sqlx::query_as::<_, TaskRow>(
            "SELECT t.* FROM workflow_tasks t \
             JOIN workflow_runs r ON r.id = t.run_id \
             WHERE t.run_id = $1 AND r.tenant_id = $2 \
             ORDER BY t.created_at ASC, t.id ASC",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(TaskRow::into_domain).collect()
    }

    pub(crate) async fn get_task_impl(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
    ) -> Result<WorkflowTask, StoreError> {
        let row = sqlx::query_as::<_, TaskRow>(
            "SELECT t.* FROM workflow_tasks t \
             JOIN workflow_runs r ON r.id = t.run_id \
             WHERE t.id = $1 AND t.run_id = $2 AND r.tenant_id = $3",
        )
        .bind(task_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::TaskNotFound(task_id))?;
        row.into_domain()
    }

    pub(crate) async fn get_latest_approval_impl(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        let row = sqlx::query_as::<_, ApprovalRow>(
            "SELECT a.* FROM approval_requests a \
             JOIN workflow_runs r ON r.id = a.run_id \
             WHERE a.run_id = $1 AND r.tenant_id = $2 \
             ORDER BY a.created_at DESC LIMIT 1",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.map(ApprovalRow::into_domain).transpose()
    }

    pub(crate) async fn list_events_impl(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        let limit_i64 = i64::from(limit.clamp(1, MAX_EVENTS_PAGE_QUERY));
        let rows = sqlx::query_as::<_, EventRow>(
            "SELECT e.seq, e.run_id, e.task_id, e.event_type, e.payload_json, e.created_at \
             FROM run_events e \
             JOIN workflow_runs r ON r.id = e.run_id \
             WHERE e.run_id = $1 AND e.seq > $2 AND r.tenant_id = $3 \
             ORDER BY e.seq ASC LIMIT $4",
        )
        .bind(run_id.as_uuid())
        .bind(after_seq)
        .bind(auth.tenant_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(EventRow::into_domain).collect())
    }

    pub(crate) async fn list_recent_events_impl(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        let rows = sqlx::query_as::<_, EventRow>(
            "SELECT e.seq, e.run_id, e.task_id, e.event_type, e.payload_json, e.created_at \
             FROM run_events e \
             JOIN workflow_runs r ON r.id = e.run_id \
             WHERE e.run_id = $1 AND r.tenant_id = $2 \
             ORDER BY e.seq DESC LIMIT $3",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .bind(i64::from(limit.clamp(1, MAX_RECENT_EVENTS_QUERY)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().rev().map(EventRow::into_domain).collect())
    }

    pub(crate) async fn get_revision_impl(
        &self,
        auth: &AuthContext,
        revision_id: RevisionId,
    ) -> Result<WorkspaceRevision, StoreError> {
        let row = sqlx::query_as::<_, RevisionRow>(
            "SELECT v.* FROM workspace_revisions v \
             JOIN workflow_runs r ON r.id = v.run_id \
             WHERE v.id = $1 AND r.tenant_id = $2",
        )
        .bind(revision_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StoreError::InvalidTransition {
            reason: format!("revision {revision_id} not found"),
        })?;
        row.into_domain()
    }
}
