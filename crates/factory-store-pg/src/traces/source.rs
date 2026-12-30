//! The rows a trace is assembled from, shared by tenant reads and the
//! exporter.

use super::*;
use crate::mapping::{RunRow, TaskRow};

impl PgStore {
    pub(crate) async fn trace_source(
        &self,
        tenant_id: Uuid,
        run_id: RunId,
    ) -> Result<TraceSource, RunStoreError> {
        // Tenant check first: every read below is by run id alone.
        let run = sqlx::query_as::<_, RunRow>(
            "SELECT * FROM workflow_runs WHERE id = $1 AND tenant_id = $2",
        )
        .bind(run_id.as_uuid())
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::RunNotFound(run_id))?
        .into_domain()?;
        // Usage before attempts: spend recorded in between then shows as
        // unattributed for one read, never as unrecorded.
        let usage = self.trace_usage(run_id).await?;
        let tasks = sqlx::query_as::<_, TaskRow>(
            "SELECT * FROM workflow_tasks WHERE run_id = $1 ORDER BY created_at, id",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .into_iter()
        .map(|row| row.into_domain().map_err(RunStoreError::from))
        .collect::<Result<Vec<_>, _>>()?;
        let attempts = self.trace_attempts(run_id).await?;
        let approvals = sqlx::query_as::<_, ApprovalRow>(
            "SELECT * FROM approval_requests WHERE run_id = $1 ORDER BY created_at, id",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .into_iter()
        .map(|row| {
            let approval = row.into_domain()?;
            Ok::<_, RunStoreError>(TraceApproval {
                id: approval.id,
                task_id: approval.task_id,
                status: approval.status,
                created_at: approval.created_at,
                resolved_at: approval.resolved_at,
            })
        })
        .collect::<Result<_, _>>()?;
        Ok(TraceSource {
            run: TraceRun {
                id: run.id,
                status: run.status,
                workflow_id: run.workflow_id,
                workflow_revision: run.workflow_revision,
                workflow_name: run.workflow_name,
                workflow_sha256: run.workflow_sha256.as_str().to_owned(),
                workflow_yaml: run.workflow_yaml,
                base_commit_sha: run.base_commit_sha.as_str().to_owned(),
                prompt: run.prompt,
                cost: run.cost_usd,
                created_at: run.created_at,
                updated_at: run.updated_at,
            },
            tasks: tasks
                .into_iter()
                .map(|task| TraceTask {
                    id: task.id,
                    state_name: task.state_name.to_string(),
                    visit_index: task.visit_index,
                    status: task.status,
                    created_at: task.created_at,
                    updated_at: task.updated_at,
                })
                .collect(),
            attempts,
            approvals,
            usage,
            pruned_at: self.trace_pruned_at(run_id).await?,
        })
    }

    pub(crate) async fn attempt_spans(
        &self,
        run_id: RunId,
        attempt_id: AttemptId,
    ) -> Result<Vec<StoredSpan>, RunStoreError> {
        let rows = sqlx::query(
            "SELECT * FROM trace_spans WHERE run_id = $1 AND attempt_id = $2 ORDER BY seq",
        )
        .bind(run_id.as_uuid())
        .bind(attempt_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(span_from_row).collect()
    }

    pub(super) async fn trace_pruned_at(
        &self,
        run_id: RunId,
    ) -> Result<Option<DateTime<Utc>>, RunStoreError> {
        let pruned: Option<Option<DateTime<Utc>>> =
            sqlx::query_scalar("SELECT spans_pruned_at FROM run_trace_cursors WHERE run_id = $1")
                .bind(run_id.as_uuid())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        Ok(pruned.flatten())
    }

    async fn trace_attempts(&self, run_id: RunId) -> Result<Vec<TraceAttempt>, RunStoreError> {
        let rows = sqlx::query(
            "SELECT a.id, a.task_id, a.attempt_number, a.status, a.exit_code, a.started_at, \
                    a.finished_at, a.cost_usd, a.error_kind, a.skills_json, a.mcp_servers_json \
             FROM task_attempts a JOIN workflow_tasks t ON t.id = a.task_id \
             WHERE t.run_id = $1 \
             ORDER BY a.started_at, a.id",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter()
            .map(|row| {
                let status: String = get(row, "status")?;
                let number: i32 = get(row, "attempt_number")?;
                let cost: Option<i64> = get(row, "cost_usd")?;
                Ok(TraceAttempt {
                    id: AttemptId::from_uuid(get(row, "id")?),
                    task_id: TaskId::from_uuid(get(row, "task_id")?),
                    number: u32::try_from(number)
                        .map_err(|_| decode_error("task_attempt", "attempt_number".to_owned()))?,
                    status: AttemptStatus::from_str(&status)?,
                    exit_code: get(row, "exit_code")?,
                    started_at: get(row, "started_at")?,
                    finished_at: get(row, "finished_at")?,
                    cost: cost.map(CostUsd::try_from_micros).transpose()?,
                    error_kind: get(row, "error_kind")?,
                    skills: json(row, "skills_json")?,
                    mcp_servers: json(row, "mcp_servers_json")?,
                })
            })
            .collect()
    }

    async fn trace_usage(&self, run_id: RunId) -> Result<Vec<UsageTotal>, RunStoreError> {
        let rows = sqlx::query(
            "SELECT * FROM attempt_model_usage WHERE run_id = $1 \
             ORDER BY attempt_id, provider, model",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter()
            .map(|row| {
                Ok(UsageTotal {
                    attempt_id: AttemptId::from_uuid(get(row, "attempt_id")?),
                    provider: get(row, "provider")?,
                    model: get(row, "model")?,
                    calls: count(row, "calls")?,
                    tokens: TokenCounts {
                        input: count(row, "input_tokens")?,
                        output: count(row, "output_tokens")?,
                        cache_read: count(row, "cache_read_tokens")?,
                        cache_write: count(row, "cache_write_tokens")?,
                        reasoning: count(row, "reasoning_tokens")?,
                    },
                    cost: CostUsd::try_from_micros(get(row, "cost_micros")?)?,
                })
            })
            .collect()
    }
}
