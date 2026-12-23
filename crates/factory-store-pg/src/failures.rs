//! Fenced task failure and retry transitions.

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::RunId;
use factory_core::model::{CostUsd, RunStatus};
use factory_core::ports::{FailTaskTransition, ScheduleRetryTransition};
use uuid::Uuid;

use crate::PgStore;
use crate::artifacts::insert_artifact_tx;
use crate::db::{map_sqlx_err, push_event_tx, set_run_status_tx};
use crate::transitions::{
    RunMetricsDelta, apply_run_metrics_tx, check_post_step_budgets, fail_run_budget_exceeded_tx,
};

impl PgStore {
    pub(crate) async fn fail_task_fenced_impl(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Update the fenced task row and derive `run_id` from it so the
        // caller-supplied run id cannot redirect run metrics/events.
        let owner_run_id: Uuid = sqlx::query_scalar(
            "UPDATE workflow_tasks \
             SET status = $1, lease_owner = NULL, lease_expires_at = NULL, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5 \
             RETURNING run_id",
        )
        .bind(failure.task_status.as_db_str())
        .bind(now)
        .bind(failure.fence.task_id.as_uuid())
        .bind(failure.fence.lease_owner.as_str())
        .bind(failure.fence.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::StaleLease {
            task_id: failure.fence.task_id,
            expected: failure.fence.lease_epoch,
        })?;
        let run_id = RunId::from_uuid(owner_run_id);
        for artifact in &failure.artifacts {
            insert_artifact_tx(&mut tx, run_id, failure.fence.task_id, artifact, now).await?;
        }

        // Debit spend and active time observed before the failure so a
        // terminally failed attempt is not free.
        if failure.cost_delta_usd > CostUsd::ZERO
            || failure.active_seconds_delta > 0
            || !failure.llm_debits.is_empty()
        {
            let metrics = RunMetricsDelta::try_new(
                run_id,
                failure.active_seconds_delta,
                failure.cost_delta_usd,
                false,
                failure.llm_debits.clone(),
            )?;
            let _budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        }

        // `OutcomeUnknown` fails the run too: no task stays runnable, so
        // leaving it `running` would only stall until the wall-clock deadline.
        set_run_status_tx(
            &mut tx,
            run_id,
            &RunStatus::Failed {
                error_code: failure.error_code.clone(),
                message: failure.message.as_str().to_owned(),
            },
            now,
        )
        .await?;

        push_event_tx(
            &mut tx,
            run_id,
            Some(failure.fence.task_id),
            "TaskFailed",
            serde_json::json!({
                "task_status": failure.task_status.as_db_str(),
                "error_code": failure.error_code,
                "message": failure.message.as_str(),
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

        // Update the fenced task row and derive `run_id` from it so the
        // caller-supplied run id cannot redirect run metrics/events.
        let owner_run_id: Uuid = sqlx::query_scalar(
            "UPDATE workflow_tasks SET status = 'retry_scheduled', lease_owner = NULL, \
             lease_expires_at = NULL, next_run_at = $1, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5 \
             RETURNING run_id",
        )
        .bind(retry.next_run_at)
        .bind(now)
        .bind(retry.fence.task_id.as_uuid())
        .bind(retry.fence.lease_owner.as_str())
        .bind(retry.fence.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::StaleLease {
            task_id: retry.fence.task_id,
            expected: retry.fence.lease_epoch,
        })?;
        let run_id = RunId::from_uuid(owner_run_id);
        for artifact in &retry.artifacts {
            insert_artifact_tx(&mut tx, run_id, retry.fence.task_id, artifact, now).await?;
        }

        push_event_tx(
            &mut tx,
            run_id,
            Some(retry.fence.task_id),
            "TaskRetryScheduled",
            serde_json::json!({
                "next_run_at": retry.next_run_at,
                "error_code": retry.error_code,
                "message": retry.message.as_str(),
            }),
            now,
        )
        .await?;

        // Debit spend and active time observed before the failure (e.g.
        // proxy-tracked LLM cost on a timed-out attempt) so retries are
        // not free (issue #83: per-connection debits are now carried on
        // the transition instead of dropped).
        if retry.cost_delta_usd > CostUsd::ZERO
            || retry.active_seconds_delta > 0
            || !retry.llm_debits.is_empty()
        {
            let metrics = RunMetricsDelta::try_new(
                run_id,
                retry.active_seconds_delta,
                retry.cost_delta_usd,
                false,
                retry.llm_debits.clone(),
            )?;
            let budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
            // A retry that already blew the run budget must fail the run
            // now (issue #83), not schedule another paid attempt.
            if let Some(reason) = check_post_step_budgets(&budgets, true) {
                fail_run_budget_exceeded_tx(&mut tx, run_id, retry.fence.task_id, &reason, now)
                    .await?;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
