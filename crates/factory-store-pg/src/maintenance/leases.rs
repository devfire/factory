//! Expired lease reclamation during maintenance sweeps.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{RunId, TaskId};
use factory_core::model::{AttemptStatus, IdempotencyPolicy, RunEventKind, RunStatus};
use factory_core::ports::SweepReport;
use factory_dsl::TaskErrorCode;
use sqlx::{Postgres, Transaction};

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx, set_run_status_tx};
use crate::mapping::ExpiredLeaseRow;
use crate::retry::retry_on_deadlock;
use crate::transitions::{RunMetricsDelta, apply_run_metrics_tx};

impl PgStore {
    /// 1. Reclaim expired running leases (`SKIP LOCKED` across active-active replicas),
    ///    charging each reclaimed attempt's active time to its run.
    ///
    /// Expiry is judged by the database clock; `now` only stamps the records.
    ///
    /// Rows are re-ordered by `(run_id, id)` before acquiring
    /// `workflow_runs` locks (via `push_event_tx` / `set_run_status_tx`),
    /// so concurrent sweeps cannot deadlock on run locks in timestamp
    /// order; [`retry_on_deadlock`] reruns the whole batch.
    pub(super) async fn reclaim_expired_leases(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), RunStoreError> {
        let (requeued, unknown) =
            retry_on_deadlock(|| self.reclaim_expired_leases_once(now, limit)).await?;
        // Counted at commit: a later sweep step may still fail.
        metrics::counter!("factory_leases_reclaimed_total", "action" => "requeued")
            .increment(requeued);
        metrics::counter!("factory_leases_reclaimed_total", "action" => "outcome_unknown")
            .increment(unknown);
        report.reclaimed_ready += requeued;
        report.marked_outcome_unknown += unknown;
        Ok(())
    }

    /// Returns how many tasks were `(requeued, marked outcome-unknown)`.
    async fn reclaim_expired_leases_once(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<(u64, u64), RunStoreError> {
        let (mut requeued, mut unknown) = (0, 0);
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let mut expired = sqlx::query_as::<_, ExpiredLeaseRow>(
            "SELECT id, run_id, idempotency_policy, last_heartbeat_at, \
                    (SELECT started_at FROM task_attempts \
                     WHERE task_id = workflow_tasks.id AND status = 'running' \
                     ORDER BY attempt_number DESC LIMIT 1) AS attempt_started_at \
             FROM workflow_tasks \
             WHERE status = 'running' AND lease_expires_at <= NOW() \
             ORDER BY lease_expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        // Canonical lock order for `workflow_runs`: `(run_id, id)`.
        expired.sort_by(|a, b| a.run_id.cmp(&b.run_id).then_with(|| a.id.cmp(&b.id)));

        for row in &expired {
            if self.reclaim_expired_lease_tx(&mut tx, row, now).await? {
                unknown += 1;
            } else {
                requeued += 1;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok((requeued, unknown))
    }

    /// Reclaims one expired lease. Returns whether the task needs
    /// reconciliation (`outcome_unknown`) rather than a plain requeue.
    async fn reclaim_expired_lease_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &ExpiredLeaseRow,
        now: DateTime<Utc>,
    ) -> Result<bool, RunStoreError> {
        let tid = TaskId::from_uuid(row.id);
        let rid = RunId::from_uuid(row.run_id);
        let policy = IdempotencyPolicy::from_str(row.idempotency_policy.as_str()).map_err(|e| {
            factory_core::error::RunStoreError::from(factory_core::error::SharedStoreError::from(e))
        })?;

        self.charge_reclaimed_active_time(
            tx,
            rid,
            row.attempt_started_at,
            row.last_heartbeat_at,
            now,
        )
        .await?;

        sqlx::query(
            "UPDATE task_attempts SET status = $1, finished_at = $2 \
             WHERE task_id = $3 AND status = $4",
        )
        .bind(AttemptStatus::LeaseExpired.as_db_str())
        .bind(now)
        .bind(tid.as_uuid())
        .bind(AttemptStatus::Running.as_db_str())
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        let requires_reconciliation = match policy {
            IdempotencyPolicy::RequiresReconciliation => true,
            IdempotencyPolicy::SafeToRepeat => false,
        };
        let next_status = if requires_reconciliation {
            "outcome_unknown"
        } else {
            "ready"
        };
        sqlx::query(
            "UPDATE workflow_tasks SET status = $1, lease_owner = NULL, lease_expires_at = NULL, \
             lease_epoch = lease_epoch + 1, updated_at = $2 WHERE id = $3",
        )
        .bind(next_status)
        .bind(now)
        .bind(tid.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        if requires_reconciliation {
            set_run_status_tx(
                tx,
                rid,
                &RunStatus::Failed {
                    error_code: TaskErrorCode::OutcomeUnknown.name().to_owned(),
                    message: "lease expired on non-idempotent task".to_owned(),
                },
                now,
            )
            .await?;
            push_event_tx(
                tx,
                rid,
                Some(tid),
                RunEventKind::TaskOutcomeUnknown,
                serde_json::json!({}),
                now,
            )
            .await?;
            // Terminal event: the run ended failed with the outcome unknown,
            // carrying its error_code and message (#468).
            push_event_tx(
                tx,
                rid,
                Some(tid),
                RunEventKind::RunCompleted,
                serde_json::json!({
                    "status": "failed",
                    "error_code": TaskErrorCode::OutcomeUnknown.name(),
                    "message": "lease expired on non-idempotent task",
                }),
                now,
            )
            .await?;
        } else {
            push_event_tx(
                tx,
                rid,
                Some(tid),
                RunEventKind::TaskLeaseExpired,
                serde_json::json!({"action": "requeued_ready"}),
                now,
            )
            .await?;
        }
        Ok(requires_reconciliation)
    }

    /// Charges a reclaimed attempt's active time (`started_at` to
    /// `last_heartbeat_at`) to its run. The worker that lost the lease never
    /// reports its elapsed time through a fenced transition, so without
    /// this `max_active_seconds` could be evaded by losing a lease.
    async fn charge_reclaimed_active_time(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        run_id: RunId,
        started_at: Option<DateTime<Utc>>,
        last_heartbeat_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let Some((started_at, last_heartbeat_at)) = started_at.zip(last_heartbeat_at) else {
            return Ok(());
        };
        let active_secs = last_heartbeat_at
            .signed_duration_since(started_at)
            .num_seconds();
        if active_secs <= 0 {
            return Ok(());
        }
        let delta = u64::try_from(active_secs).unwrap_or(0);
        let metrics = RunMetricsDelta::try_new(run_id, delta, false)?;
        apply_run_metrics_tx(tx, &metrics, now).await?;
        Ok(())
    }
}
