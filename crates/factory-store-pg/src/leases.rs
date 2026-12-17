use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{AttemptId, ExternalExecutionId, LeaseEpoch, RunId, TaskId, WorkerId};
use factory_core::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, RunLimits, RunStatus, TaskAttempt,
    TaskStatus,
};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx};
use crate::mapping::{encode_run_status, row_to_revision, row_to_run, row_to_task};

impl PgStore {
    pub(crate) async fn claim_next_task_impl(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let maybe_row = sqlx::query(
            "SELECT * FROM workflow_tasks \
             WHERE status = 'ready' \
             ORDER BY created_at ASC, id ASC \
             FOR UPDATE SKIP LOCKED \
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = maybe_row else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(None);
        };

        let mut task = row_to_task(&row)?;
        let new_epoch = task.lease_epoch.next();
        let lease_secs = i64::try_from(lease_ttl.as_secs()).unwrap_or(60);
        let lease_expires_at = now + ChronoDuration::seconds(lease_secs);

        sqlx::query(
            "UPDATE workflow_tasks \
             SET status = 'running', lease_owner = $1, lease_epoch = $2, \
                 lease_expires_at = $3, last_heartbeat_at = $4, updated_at = $4 \
             WHERE id = $5",
        )
        .bind(worker_id.as_str())
        .bind(new_epoch.as_i64())
        .bind(lease_expires_at)
        .bind(now)
        .bind(task.id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        task.status = TaskStatus::Running;
        task.lease_owner = Some(worker_id.clone());
        task.lease_epoch = new_epoch;
        task.lease_expires_at = Some(lease_expires_at);
        task.updated_at = now;

        sqlx::query(
            "UPDATE workflow_runs SET status = 'running', updated_at = $1 \
             WHERE id = $2 AND status = 'pending'",
        )
        .bind(now)
        .bind(task.run_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let run_row = sqlx::query("SELECT * FROM workflow_runs WHERE id = $1")
            .bind(task.run_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let run = row_to_run(&run_row)?;

        let input_revision = if let Some(rev_id) = task.input_revision_id {
            let rev_row = sqlx::query("SELECT * FROM workspace_revisions WHERE id = $1")
                .bind(rev_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
            rev_row.as_ref().map(row_to_revision).transpose()?
        } else {
            None
        };

        push_event_tx(
            &mut tx,
            task.run_id,
            Some(task.id),
            "TaskClaimed",
            serde_json::json!({
                "worker_id": worker_id.as_str(),
                "lease_epoch": new_epoch.as_i64(),
                "state_name": task.state_name.as_str(),
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(Some(ClaimedTask {
            run,
            task,
            input_revision,
            lease_owner: worker_id.clone(),
            lease_epoch: new_epoch,
        }))
    }

    pub(crate) async fn renew_lease_impl(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let lease_secs = i64::try_from(lease_ttl.as_secs()).unwrap_or(60);
        let lease_expires_at = now + ChronoDuration::seconds(lease_secs);

        let res = sqlx::query(
            "UPDATE workflow_tasks \
             SET lease_expires_at = $1, last_heartbeat_at = $2, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5",
        )
        .bind(lease_expires_at)
        .bind(now)
        .bind(task_id.as_uuid())
        .bind(lease_owner.as_str())
        .bind(lease_epoch.as_i64())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        if res.rows_affected() == 0 {
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        }
        Ok(())
    }

    // Cohesive single-transaction attempt-start; splitting it would fragment the atomic SQL flow.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn record_attempt_started_impl(

        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        external_id: &ExternalExecutionId,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let owner_run_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT run_id FROM workflow_tasks \
             WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND lease_epoch = $3 \
             FOR UPDATE",
        )
        .bind(task_id.as_uuid())
        .bind(lease_owner.as_str())
        .bind(lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(owner_run_id) = owner_run_id else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        };
        let run_id = RunId::from_uuid(owner_run_id);

        // Lock the parent run row so concurrent attempt starts cannot race past the cap.
        let limits_json: serde_json::Value =
            sqlx::query_scalar("SELECT limits_json FROM workflow_runs WHERE id = $1 FOR UPDATE")
                .bind(run_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let limits: RunLimits =
            serde_json::from_value(limits_json).map_err(|e| StoreError::Decode {
                entity: "workflow_run",
                message: format!("invalid limits_json: {e}"),
                source: Some(Box::new(e)),
            })?;

        let run_attempts: i32 = sqlx::query_scalar(
            "SELECT COUNT(*)::int AS cnt \
             FROM task_attempts a \
             JOIN workflow_tasks t ON t.id = a.task_id \
             WHERE t.run_id = $1",
        )
        .bind(run_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let used_invocations = u32::try_from(run_attempts).unwrap_or(u32::MAX);
        if used_invocations >= limits.max_agent_invocations() {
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

            let (status_str, detail_json) = encode_run_status(&RunStatus::Failed {
                error_code: "BudgetExceeded".to_owned(),
                message: reason.clone(),
            });
            sqlx::query(
                "UPDATE workflow_runs SET status = $1, status_detail_json = $2, updated_at = $3 \
                 WHERE id = $4",
            )
            .bind(status_str)
            .bind(detail_json)
            .bind(now)
            .bind(run_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            push_event_tx(
                &mut tx,
                run_id,
                Some(task_id),
                "TaskFailed",
                serde_json::json!({
                    "task_status": TaskStatus::Failed.as_db_str(),
                    "error_code": "BudgetExceeded",
                    "message": reason,
                }),
                now,
            )
            .await?;

            tx.commit().await.map_err(map_sqlx_err)?;
            return Err(StoreError::BudgetExceeded { reason });
        }

        let cnt: i32 =
            sqlx::query_scalar("SELECT COUNT(*)::int AS cnt FROM task_attempts WHERE task_id = $1")
                .bind(task_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let attempt_num_i32 = cnt.saturating_add(1);
        let attempt_id = AttemptId::new();

        sqlx::query(
            "INSERT INTO task_attempts (id, task_id, attempt_number, external_execution_id, status, started_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(attempt_id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(attempt_num_i32)
        .bind(external_id.as_str())
        .bind(AttemptStatus::Running.as_db_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(TaskAttempt {
            id: attempt_id,
            task_id,
            attempt_number: u32::try_from(attempt_num_i32).unwrap_or(1),
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at: now,
            finished_at: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn record_attempt_finished_impl(
        &self,
        attempt_id: AttemptId,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        status: AttemptStatus,
        exit_code: Option<i32>,
        cost_usd: Option<CostUsd>,
        error_kind: Option<AttemptErrorKind>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        // Fenced on the live lease: a worker whose lease was reclaimed
        // (attempt already `lease_expired`, task re-claimed under a new
        // epoch) must not overwrite the recorded outcome.
        let res = sqlx::query(
            "UPDATE task_attempts a \
             SET status = $1, exit_code = $2, cost_usd = $3, error_kind = $4, finished_at = $5 \
             FROM workflow_tasks t \
             WHERE a.id = $6 AND a.task_id = $7 AND a.status = 'running' \
               AND t.id = a.task_id AND t.status = 'running' \
               AND t.lease_owner = $8 AND t.lease_epoch = $9",
        )
        .bind(status.as_db_str())
        .bind(exit_code)
        .bind(cost_usd.map(CostUsd::as_micros))
        .bind(error_kind.map(AttemptErrorKind::as_db_str))
        .bind(now)
        .bind(attempt_id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(lease_owner.as_str())
        .bind(lease_epoch.as_i64())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        }
        Ok(())
    }
}
