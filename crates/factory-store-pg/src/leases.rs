//! Lease renewal and attempt records.
//!
//! Lease claim, renewal and reclaim use PostgreSQL `NOW()`, because they are
//! compared across workers whose clocks may disagree. Other deadlines (retry,
//! approval, wall clock, quarantine) still use the caller's `now`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{AttemptId, ExternalExecutionId, RunId};
use factory_core::model::{
    AttemptErrorKind, AttemptKind, AttemptStatus, RunEventKind, RunLimits, TaskAttempt, TaskStatus,
};
use factory_core::ports::{FinishAttemptRequest, LeaseFence};
use factory_dsl::TaskErrorCode;

use crate::PgStore;
use crate::db::{decode_json, lease_ttl_micros, map_sqlx_err, push_event_tx};
use crate::fence::{fence_task_tx, require_running_attempt};

impl PgStore {
    pub(crate) async fn renew_lease_inner(
        &self,
        fence: &LeaseFence,
        lease_ttl: Duration,
    ) -> Result<(), RunStoreError> {
        let task_id = fence.task_id;
        let lease_owner = &fence.lease_owner;
        let lease_epoch = fence.lease_epoch;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        fence_task_tx(&mut tx, task_id, lease_owner, lease_epoch).await?;
        sqlx::query(
            "UPDATE workflow_tasks \
             SET lease_expires_at = NOW() + $1 * INTERVAL '1 microsecond', \
                 last_heartbeat_at = NOW(), updated_at = NOW() \
             WHERE id = $2",
        )
        .bind(lease_ttl_micros(lease_ttl)?)
        .bind(task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    // Cohesive single-transaction attempt-start; splitting it would fragment the atomic SQL flow.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn record_attempt_started_inner(
        &self,
        fence: &LeaseFence,
        external_id: &ExternalExecutionId,
        kind: AttemptKind,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        let task_id = fence.task_id;
        let lease_owner = &fence.lease_owner;
        let lease_epoch = fence.lease_epoch;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let task_row = fence_task_tx(&mut tx, task_id, lease_owner, lease_epoch).await?;
        let run_id = RunId::from_uuid(task_row.run_id);

        // Lock the parent run row so concurrent attempt starts cannot race past the cap.
        let limits_json: serde_json::Value =
            sqlx::query_scalar("SELECT limits_json FROM workflow_runs WHERE id = $1 FOR UPDATE")
                .bind(run_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let limits: RunLimits = decode_json(limits_json, "workflow_run", "limits_json")?;

        // Only agent invocations count: command/publish attempts and
        // attempts that failed in pre-flight (harness never started) are
        // excluded, so a step's own retries cannot starve the run.
        let run_attempts: i32 = sqlx::query_scalar(
            "SELECT COUNT(*)::int AS cnt \
             FROM task_attempts a \
             JOIN workflow_tasks t ON t.id = a.task_id \
             WHERE t.run_id = $1 AND a.is_agent_invocation \
             AND a.error_kind IS DISTINCT FROM $2",
        )
        .bind(run_id.as_uuid())
        .bind(AttemptErrorKind::PrepareFailed.as_db_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let used_invocations = u32::try_from(run_attempts).unwrap_or(u32::MAX);
        if kind.is_agent() && used_invocations >= limits.max_agent_invocations() {
            let reason = format!(
                "max_agent_invocations exceeded ({used_invocations}/{})",
                limits.max_agent_invocations()
            );
            sqlx::query(
                "UPDATE workflow_tasks \
                 SET status = 'failed', lease_owner = NULL, lease_expires_at = NULL, updated_at = $1 \
                 WHERE id = $2",
            )
            .bind(now)
            .bind(task_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            // TaskFailed before the terminal RunCompleted, like every
            // other run-ending path: a consumer that stops at the
            // terminal event must already have seen the reason (#469).
            push_event_tx(
                &mut tx,
                run_id,
                Some(task_id),
                RunEventKind::TaskFailed,
                serde_json::json!({
                    "task_status": TaskStatus::Failed.as_db_str(),
                    "error_code": TaskErrorCode::BudgetExceeded.name(),
                    "message": reason.clone(),
                }),
                now,
            )
            .await?;

            crate::transitions::fail_run_budget_exceeded_tx(&mut tx, run_id, task_id, &reason, now)
                .await?;

            tx.commit().await.map_err(map_sqlx_err)?;
            return Err(RunStoreError::BudgetExceeded { reason });
        }

        let cnt: i32 =
            sqlx::query_scalar("SELECT COUNT(*)::int AS cnt FROM task_attempts WHERE task_id = $1")
                .bind(task_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let attempt_num_i32 = cnt.saturating_add(1);
        // Retry ordinal (#386): only attempts that really failed count
        // (`failed` with an error kind other than `PrepareFailed`).
        // Pre-flight (`PrepareFailed`), shutdown-cancelled (`cancelled`)
        // and lost-lease (`lease_expired`) attempts do not consume
        // `max_attempts`; `attempt_number` above stays the unique
        // ordinal over every attempt row.
        let failed_cnt: i32 = sqlx::query_scalar(
            "SELECT COUNT(*)::int AS cnt FROM task_attempts \
             WHERE task_id = $1 AND status = $2 AND error_kind IS DISTINCT FROM $3",
        )
        .bind(task_id.as_uuid())
        .bind(AttemptStatus::Failed.as_db_str())
        .bind(AttemptErrorKind::PrepareFailed.as_db_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let retry_attempt_num_i32 = failed_cnt.saturating_add(1);
        let attempt_id = AttemptId::new();

        // `started_at` is stamped on the database clock, like
        // `last_heartbeat_at`: the reclaim sweep charges
        // `last_heartbeat_at - started_at`, so both ends of that span must
        // share one clock or worker/DB clock skew becomes active time.
        let started_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO task_attempts (id, task_id, attempt_number, external_execution_id, status, started_at, is_agent_invocation) \
             VALUES ($1, $2, $3, $4, $5, NOW(), $6) RETURNING started_at",
        )
        .bind(attempt_id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(attempt_num_i32)
        .bind(external_id.as_str())
        .bind(AttemptStatus::Running.as_db_str())
        .bind(kind.is_agent())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            run_id,
            Some(task_id),
            RunEventKind::AttemptStarted,
            serde_json::json!({
                "attempt_id": attempt_id.as_uuid(),
                "attempt_number": attempt_num_i32,
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(TaskAttempt {
            id: attempt_id,
            task_id,
            attempt_number: u32::try_from(attempt_num_i32).unwrap_or(1),
            retry_attempt_number: u32::try_from(retry_attempt_num_i32).unwrap_or(1),
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    pub(crate) async fn record_attempt_skills_inner(
        &self,
        attempt_id: factory_core::ids::AttemptId,
        fence: &LeaseFence,
        skills: &[factory_core::skill::ResolvedSkillRef],
    ) -> Result<(), RunStoreError> {
        let task_id = fence.task_id;
        let lease_owner = &fence.lease_owner;
        let lease_epoch = fence.lease_epoch;
        let skills_json = serde_json::to_value(skills).map_err(|e| RunStoreError::Backend {
            message: format!("attempt skills serialize failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        // A reclaimed attempt must not be overwritten by its previous owner.
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        fence_task_tx(&mut tx, task_id, lease_owner, lease_epoch).await?;
        let res = sqlx::query(
            "UPDATE task_attempts SET skills_json = $1 \
             WHERE id = $2 AND task_id = $3 AND status = 'running'",
        )
        .bind(skills_json)
        .bind(attempt_id.as_uuid())
        .bind(task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        require_running_attempt(res.rows_affected(), task_id, lease_epoch)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(crate) async fn record_attempt_finished_inner(
        &self,
        finish: FinishAttemptRequest,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let FinishAttemptRequest {
            attempt_id,
            fence,
            status,
            exit_code,
            error_kind,
            llm_provider_id,
        } = finish;
        // Fenced on the live lease: a worker whose lease was reclaimed
        // (attempt already `lease_expired`, task re-claimed under a new
        // epoch) must not overwrite the recorded outcome.
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        fence_task_tx(
            &mut tx,
            fence.task_id,
            &fence.lease_owner,
            fence.lease_epoch,
        )
        .await?;
        let res = sqlx::query(
            "UPDATE task_attempts \
             SET status = $1, exit_code = $2, error_kind = $3, finished_at = $4, \
                 llm_provider_id = $7 \
             WHERE id = $5 AND task_id = $6 AND status = 'running'",
        )
        .bind(status.as_db_str())
        .bind(exit_code)
        .bind(error_kind.map(AttemptErrorKind::as_db_str))
        .bind(now)
        .bind(attempt_id.as_uuid())
        .bind(fence.task_id.as_uuid())
        .bind(llm_provider_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        require_running_attempt(res.rows_affected(), fence.task_id, fence.lease_epoch)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
