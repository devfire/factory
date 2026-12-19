use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::RunId;
use factory_core::model::{CostUsd, RunStatus, TaskStatus};
use factory_core::ports::{FailTaskTransition, ScheduleRetryTransition};

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx};
use crate::mapping::encode_run_status;
use crate::transitions::{RunMetricsDelta, apply_run_metrics_tx};
use uuid::Uuid;

impl PgStore {
    pub(crate) async fn fail_task_fenced_impl(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Lock the task row and derive `run_id` from it so the caller-
        // supplied run id cannot redirect run metrics/events to another run.
        let owner_run_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT run_id FROM workflow_tasks \
             WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND lease_epoch = $3 \
             FOR UPDATE",
        )
        .bind(failure.task_id.as_uuid())
        .bind(failure.lease_owner.as_str())
        .bind(failure.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(owner_run_id) = owner_run_id else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: failure.task_id,
                expected: failure.lease_epoch,
            });
        };
        let run_id = RunId::from_uuid(owner_run_id);

        let updated = sqlx::query(
            "UPDATE workflow_tasks \
             SET status = $1, lease_owner = NULL, lease_expires_at = NULL, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5",
        )
        .bind(failure.task_status.as_db_str())
        .bind(now)
        .bind(failure.task_id.as_uuid())
        .bind(failure.lease_owner.as_str())
        .bind(failure.lease_epoch.as_i64())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if updated.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: failure.task_id,
                expected: failure.lease_epoch,
            });
        }

        // Debit spend and active time observed before the failure so a
        // terminally failed attempt is not free.
        if failure.cost_delta_usd > CostUsd::ZERO
            || failure.active_seconds_delta > 0
            || !failure.llm_debits.is_empty()
        {
            let metrics = RunMetricsDelta {
                run_id,
                active_seconds_delta: i64::try_from(failure.active_seconds_delta).map_err(|_| {
                    StoreError::InvalidTransition {
                        reason: format!(
                            "active_seconds_delta out of range: {}",
                            failure.active_seconds_delta
                        ),
                    }
                })?,
                cost_delta_usd: failure.cost_delta_usd,
                count_transition: false,
                llm_debits: failure.llm_debits.clone(),
            };
            let _budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        }

        // Only a genuine task failure fails the run. `OutcomeUnknown`
        // (worker-shutdown reconciliation) leaves the run untouched, per
        // the task_exec contract: shutdown is not a task failure.
        if matches!(failure.task_status, TaskStatus::Failed) {
            let (status_str, detail_json) = encode_run_status(&RunStatus::Failed {
                error_code: failure.error_code.clone(),
                message: failure.message.clone(),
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
        }

        push_event_tx(
            &mut tx,
            run_id,
            Some(failure.task_id),
            "TaskFailed",
            serde_json::json!({
                "task_status": failure.task_status.as_db_str(),
                "error_code": failure.error_code,
                "message": failure.message,
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(crate) async fn schedule_retry_fenced_impl(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Lock the task row and derive `run_id` from it so the caller-
        // supplied run id cannot redirect run metrics/events to another run.
        let owner_run_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT run_id FROM workflow_tasks \
             WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND lease_epoch = $3 \
             FOR UPDATE",
        )
        .bind(retry.task_id.as_uuid())
        .bind(retry.lease_owner.as_str())
        .bind(retry.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(owner_run_id) = owner_run_id else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: retry.task_id,
                expected: retry.lease_epoch,
            });
        };
        let run_id = RunId::from_uuid(owner_run_id);

        let updated = sqlx::query(
            "UPDATE workflow_tasks SET status = 'retry_scheduled', lease_owner = NULL, \
             lease_expires_at = NULL, next_run_at = $1, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5",
        )
        .bind(retry.next_run_at)
        .bind(now)
        .bind(retry.task_id.as_uuid())
        .bind(retry.lease_owner.as_str())
        .bind(retry.lease_epoch.as_i64())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if updated.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: retry.task_id,
                expected: retry.lease_epoch,
            });
        }

        push_event_tx(
            &mut tx,
            run_id,
            Some(retry.task_id),
            "TaskRetryScheduled",
            serde_json::json!({
                "next_run_at": retry.next_run_at,
                "error_code": retry.error_code,
                "message": retry.message,
            }),
            now,
        )
        .await?;

        // Debit spend and active time observed before the failure (e.g.
        // proxy-tracked LLM cost on a timed-out attempt) so retries are
        // not free.
        if retry.cost_delta_usd > CostUsd::ZERO || retry.active_seconds_delta > 0 {
            let metrics = RunMetricsDelta {
                run_id,
                active_seconds_delta: i64::try_from(retry.active_seconds_delta).map_err(|_| {
                    StoreError::InvalidTransition {
                        reason: format!(
                            "active_seconds_delta out of range: {}",
                            retry.active_seconds_delta
                        ),
                    }
                })?,
                cost_delta_usd: retry.cost_delta_usd,
                count_transition: false,
                llm_debits: Vec::new(),
            };
            let _budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
