//! Fenced task failure and retry transitions.

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::RunId;
use factory_core::model::{RunEventKind, RunStatus, TaskStatus};
use factory_core::ports::{FailTaskTransition, ScheduleRetryTransition};

use crate::PgStore;
use crate::artifacts::insert_artifact_tx;
use crate::db::{map_sqlx_err, push_event_tx, set_run_status_tx};
use crate::fence::fence_task_tx;
use crate::transitions::{
    RunMetricsDelta, apply_run_metrics_tx, check_post_step_budgets, fail_run_budget_exceeded_tx,
};

impl PgStore {
    pub(crate) async fn fail_task_fenced_inner(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Derive `run_id` from the fenced task row so the caller-supplied
        // run id cannot redirect run metrics/events.
        let task_row = fence_task_tx(
            &mut tx,
            failure.fence.task_id,
            &failure.fence.lease_owner,
            failure.fence.lease_epoch,
        )
        .await?;
        let run_id = RunId::from_uuid(task_row.run_id);
        sqlx::query(
            "UPDATE workflow_tasks \
             SET status = $1, lease_owner = NULL, lease_expires_at = NULL, updated_at = $2 \
             WHERE id = $3",
        )
        .bind(failure.task_status.as_db_str())
        .bind(now)
        .bind(failure.fence.task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        for artifact in &failure.artifacts {
            insert_artifact_tx(&mut tx, run_id, failure.fence.task_id, artifact, now).await?;
        }

        // Active time counts for failed attempts too; spend is already
        // debited by `record_attempt_spend`.
        let metrics = RunMetricsDelta::try_new(run_id, failure.active_seconds_delta, false)?;
        apply_run_metrics_tx(&mut tx, &metrics, now).await?;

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
            RunEventKind::TaskFailed,
            serde_json::json!({
                "task_status": failure.task_status.as_db_str(),
                "error_code": failure.error_code,
                "message": failure.message.as_str(),
            }),
            now,
        )
        .await?;

        // Terminal event: the run ended failed, so stream consumers must
        // not wait for a RunCompleted that would never come. It carries
        // the failure's error_code and message like every other failed
        // RunCompleted (#468).
        push_event_tx(
            &mut tx,
            run_id,
            Some(failure.fence.task_id),
            RunEventKind::RunCompleted,
            serde_json::json!({
                "status": "failed",
                "error_code": failure.error_code,
                "message": failure.message.as_str(),
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(crate) async fn schedule_retry_fenced_inner(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Derive `run_id` from the locked task row so the caller-supplied
        // run id cannot redirect run metrics/events.
        let task_id = retry.fence.task_id;
        let task_row = fence_task_tx(
            &mut tx,
            task_id,
            &retry.fence.lease_owner,
            retry.fence.lease_epoch,
        )
        .await?;
        let run_id = RunId::from_uuid(task_row.run_id);
        for artifact in &retry.artifacts {
            insert_artifact_tx(&mut tx, run_id, task_id, artifact, now).await?;
        }

        // A retry that already blew the run budget must fail the task and the
        // run now (issue #83), not schedule another paid attempt.
        let metrics = RunMetricsDelta::try_new(run_id, retry.active_seconds_delta, false)?;
        let budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        let over_budget = check_post_step_budgets(&budgets, true);
        let (task_status, next_run_at) = if over_budget.is_some() {
            (TaskStatus::Failed, None)
        } else {
            (TaskStatus::RetryScheduled, Some(retry.next_run_at))
        };
        sqlx::query(
            "UPDATE workflow_tasks SET status = $1, lease_owner = NULL, \
             lease_expires_at = NULL, next_run_at = $2, updated_at = $3 WHERE id = $4",
        )
        .bind(task_status.as_db_str())
        .bind(next_run_at)
        .bind(now)
        .bind(task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if let Some(reason) = over_budget {
            push_event_tx(
                &mut tx,
                run_id,
                Some(task_id),
                RunEventKind::TaskFailed,
                serde_json::json!({
                    "task_status": task_status.as_db_str(),
                    "error_code": retry.error_code,
                    "message": retry.message.as_str(),
                }),
                now,
            )
            .await?;
            fail_run_budget_exceeded_tx(&mut tx, run_id, task_id, &reason, now).await?;
        } else {
            push_event_tx(
                &mut tx,
                run_id,
                Some(task_id),
                RunEventKind::TaskRetryScheduled,
                serde_json::json!({
                    "next_run_at": retry.next_run_at,
                    "error_code": retry.error_code,
                    "message": retry.message.as_str(),
                }),
                now,
            )
            .await?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
