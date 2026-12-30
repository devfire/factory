use std::str::FromStr;

use async_trait::async_trait;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{AttemptId, ExternalExecutionId, RunId, Sha256Hex, TaskId, WorkflowId};
use factory_core::model::{
    ApprovalRequest, AttemptErrorKind, AttemptStatus, CostUsd, InlineWorkflowSnapshot,
    LiveOutputChunk, RunEvent, RunSummary, TaskAttempt, WorkflowRun, WorkflowTask,
};
use factory_core::ports::{
    ApprovalDecisionAccess, MAX_EVENTS_PAGE_QUERY, MAX_RECENT_EVENTS_QUERY, RunListCursor,
    RunQueryStore,
};
use sqlx::FromRow;
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::mapping::{
    ApprovalRow, EventRow, InlineSnapshotRow, RUN_LIST_COLUMNS, RunListRow, RunRow, RunSummaryRow,
    TaskRow, run_summary_query,
};

#[derive(FromRow)]
struct AttemptRow {
    id: Uuid,
    task_id: Uuid,
    attempt_number: i32,
    retry_attempt_number: i32,
    external_execution_id: String,
    status: String,
    exit_code: Option<i32>,
    cost_usd: Option<i64>,
    error_kind: Option<String>,
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

impl AttemptRow {
    fn into_domain(self) -> Result<TaskAttempt, RunStoreError> {
        let status = AttemptStatus::from_str(self.status.as_str())?;
        let error_kind = self
            .error_kind
            .as_deref()
            .map(AttemptErrorKind::from_str)
            .transpose()?;
        let cost_usd = self.cost_usd.map(CostUsd::try_from_micros).transpose()?;
        Ok(TaskAttempt {
            id: AttemptId::from_uuid(self.id),
            task_id: TaskId::from_uuid(self.task_id),
            attempt_number: u32::try_from(self.attempt_number).map_err(|_| {
                RunStoreError::Decode {
                    entity: "task_attempt",
                    message: format!("invalid attempt_number: {}", self.attempt_number),
                    source: None,
                }
            })?,
            retry_attempt_number: u32::try_from(self.retry_attempt_number).map_err(|_| {
                RunStoreError::Decode {
                    entity: "task_attempt",
                    message: format!(
                        "invalid retry_attempt_number: {}",
                        self.retry_attempt_number
                    ),
                    source: None,
                }
            })?,
            external_execution_id: ExternalExecutionId::parse(&self.external_execution_id)?,
            status,
            exit_code: self.exit_code,
            cost_usd,
            error_kind,
            started_at: self.started_at,
            finished_at: self.finished_at,
        })
    }
}

#[async_trait]
impl RunQueryStore for PgStore {
    async fn approval_decision_access(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<ApprovalDecisionAccess, RunStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let access = crate::approvals::decision_access_tx(&mut tx, auth, run_id).await?;
        tx.rollback().await.map_err(map_sqlx_err)?;
        Ok(access)
    }

    async fn get_run(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<WorkflowRun, RunStoreError> {
        let row = sqlx::query_as::<_, RunRow>(
            "SELECT * FROM workflow_runs WHERE id = $1 AND tenant_id = $2",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::RunNotFound(run_id))?;
        row.into_domain().map_err(Into::into)
    }

    async fn list_runs(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        let limit_i64 = i64::from(limit.min(500));
        let (after_at, after_id) =
            after.map_or((None, None), |c| (Some(c.created_at), Some(c.id.as_uuid())));
        let rows = sqlx::query_as::<_, RunListRow>(&format!(
            "SELECT {RUN_LIST_COLUMNS} FROM workflow_runs WHERE tenant_id = $1 \
             AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3)) \
             ORDER BY created_at DESC, id DESC LIMIT $4"
        ))
        .bind(auth.tenant_id)
        .bind(after_at)
        .bind(after_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_run_summaries(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        let rows = sqlx::query_as::<_, RunSummaryRow>(run_summary_query!(
            "WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2"
        ))
        .bind(auth.tenant_id)
        .bind(i64::from(limit.min(500)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_runs_by_workflow_sha(
        &self,
        auth: &AuthContext,
        workflow_sha256: &Sha256Hex,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        let rows = sqlx::query_as::<_, RunSummaryRow>(run_summary_query!(
            "WHERE tenant_id = $1 AND workflow_sha256 = $2 ORDER BY created_at DESC LIMIT $3"
        ))
        .bind(auth.tenant_id)
        .bind(workflow_sha256.as_str())
        .bind(i64::from(limit.min(500)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_inline_snapshots(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<InlineWorkflowSnapshot>, RunStoreError> {
        let limit_i64 = i64::from(limit.min(500));
        // One row per distinct inline definition, over every inline run:
        // only the aggregated columns leave the DB, never
        // workflow_yaml/prompt, however many runs there are.
        let rows = sqlx::query_as::<_, InlineSnapshotRow>(
            "WITH counts AS (\
                 SELECT workflow_sha256, COUNT(*)::bigint AS runs_count \
                 FROM workflow_runs \
                 WHERE tenant_id = $1 AND workflow_id IS NULL \
                 GROUP BY workflow_sha256), \
             latest AS (\
                 SELECT DISTINCT ON (workflow_sha256) workflow_sha256, workflow_name, created_at \
                 FROM workflow_runs \
                 WHERE tenant_id = $1 AND workflow_id IS NULL \
                 ORDER BY workflow_sha256, created_at DESC) \
             SELECT l.workflow_sha256, l.workflow_name, c.runs_count, \
                    l.created_at AS latest_run_at \
             FROM latest l \
             JOIN counts c ON c.workflow_sha256 = l.workflow_sha256 \
             ORDER BY l.created_at DESC, l.workflow_sha256 ASC \
             LIMIT $2",
        )
        .bind(auth.tenant_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_tasks(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, RunStoreError> {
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
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_attempts(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<TaskAttempt>, RunStoreError> {
        let rows = sqlx::query_as::<_, AttemptRow>(
            "SELECT a.id, a.task_id, a.attempt_number, \
             (SELECT COUNT(*)::int FROM task_attempts p \
              WHERE p.task_id = a.task_id AND p.attempt_number < a.attempt_number \
              AND p.status = 'failed' AND p.error_kind IS DISTINCT FROM 'PrepareFailed') + 1 \
             AS retry_attempt_number, \
             a.external_execution_id, a.status, \
             a.exit_code, a.cost_usd, a.error_kind, a.started_at, a.finished_at \
             FROM task_attempts a \
             JOIN workflow_tasks t ON t.id = a.task_id \
             JOIN workflow_runs r ON r.id = t.run_id \
             WHERE t.run_id = $1 AND r.tenant_id = $2 \
             ORDER BY t.created_at ASC, t.id ASC, a.attempt_number ASC",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(AttemptRow::into_domain).collect()
    }

    async fn get_task(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
    ) -> Result<WorkflowTask, RunStoreError> {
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
        .ok_or(RunStoreError::TaskNotFound(task_id))?;
        row.into_domain().map_err(Into::into)
    }

    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, RunStoreError> {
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
        row.map(|row| row.into_domain().map_err(Into::into))
            .transpose()
    }

    async fn list_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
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
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_recent_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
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
        rows.into_iter()
            .rev()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn list_workflow_runs(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        self.list_workflow_runs_inner(auth, workflow_id, limit, after)
            .await
    }

    async fn list_task_output(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<LiveOutputChunk>, RunStoreError> {
        self.list_task_output_inner(auth, run_id, after_seq, limit)
            .await
    }
}
