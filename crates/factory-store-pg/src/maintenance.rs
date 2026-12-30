use std::str::FromStr;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{ApprovalId, RunId, TaskId};
use factory_core::model::{AttemptStatus, IdempotencyPolicy, RunEventKind, RunStatus, TaskStatus};
use factory_core::ports::SweepReport;
use factory_dsl::TaskErrorCode;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{
    due_in, map_sqlx_err, push_event_tx, run_status_values, set_run_status_tx, task_status_values,
};
use crate::mapping::{DueTaskRow, ExpiredApprovalRow, ExpiredLeaseRow};
use crate::retry::retry_on_deadlock;
use crate::transitions::{RunMetricsDelta, apply_run_metrics_tx};

impl PgStore {
    pub(crate) async fn sweep_maintenance_inner(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, RunStoreError> {
        let limit = i64::from(batch_limit.clamp(1, 500));
        let mut report = SweepReport::default();

        self.reclaim_expired_leases(now, limit, &mut report).await?;
        self.settle_orphaned_reservations(now).await?;
        self.promote_due_retries(now, limit, &mut report).await?;
        self.expire_pending_approvals(now, limit, &mut report)
            .await?;
        self.enforce_wall_clock_deadlines(now, limit, &mut report)
            .await?;
        self.prune_expired(now, &mut report).await?;

        Ok(report)
    }

    /// The earliest time any time-based sweep step has work. The predicates
    /// mirror the steps of [`Self::sweep_maintenance_impl`]; `LEAST` skips
    /// the `NULL` of a step with nothing scheduled.
    pub(crate) async fn next_maintenance_due_inner(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<std::time::Duration>, RunStoreError> {
        let millis: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM LEAST( \
                 (SELECT MIN(lease_expires_at) - NOW() FROM workflow_tasks \
                  WHERE status = 'running'), \
                 (SELECT MIN(next_run_at) - $1 FROM workflow_tasks t \
                  WHERE status = 'retry_scheduled' \
                    AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.id = t.run_id \
                                AND r.status = ANY($2))), \
                 (SELECT MIN(expires_at) - $1 FROM approval_requests WHERE status = 'pending'), \
                 (SELECT MIN(wall_clock_deadline_at) - $1 FROM workflow_runs \
                  WHERE status = ANY($2)) \
             )) * 1000)::BIGINT",
        )
        .bind(now)
        .bind(run_status_values())
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(due_in(millis))
    }

    /// Releases spend-ceiling reservations whose attempt is no longer
    /// running (issue #524): lease reclaim, worker crash, or pre-flight
    /// failure that never recorded spend. The backstop behind the
    /// worker's own settle calls; indexed by the partial indexes.
    async fn settle_orphaned_reservations(&self, now: DateTime<Utc>) -> Result<(), RunStoreError> {
        sqlx::query(
            "UPDATE llm_spend_reservations SET settled_at = $1 \
             WHERE settled_at IS NULL \
             AND attempt_id IN (SELECT id FROM task_attempts WHERE status <> 'running')",
        )
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    /// 1. Reclaim expired running leases (`SKIP LOCKED` across active-active replicas),
    ///    charging each reclaimed attempt's active time to its run.
    ///
    /// Expiry is judged by the database clock; `now` only stamps the records.
    ///
    /// Rows are re-ordered by `(run_id, id)` before acquiring
    /// `workflow_runs` locks (via `push_event_tx` / `set_run_status_tx`),
    /// so concurrent sweeps cannot deadlock on run locks in timestamp
    /// order; [`retry_on_deadlock`] reruns the whole batch.
    async fn reclaim_expired_leases(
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

    /// 2. Promote due retries.
    ///
    /// Sorted by `(run_id, id)` before `workflow_runs` locks; deadlock
    /// retry as in (1).
    async fn promote_due_retries(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), RunStoreError> {
        report.promoted_retries +=
            retry_on_deadlock(|| self.promote_due_retries_once(now, limit)).await?;
        Ok(())
    }

    async fn promote_due_retries_once(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, RunStoreError> {
        let mut promoted = 0;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let mut due = sqlx::query_as::<_, DueTaskRow>(
            "SELECT id, run_id FROM workflow_tasks t \
             WHERE status = 'retry_scheduled' AND next_run_at <= $1 \
               AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.id = t.run_id \
                           AND r.status = ANY($3)) \
             ORDER BY next_run_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .bind(run_status_values())
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        due.sort_by(|a, b| a.run_id.cmp(&b.run_id).then_with(|| a.id.cmp(&b.id)));

        for row in due {
            let tid = TaskId::from_uuid(row.id);
            let rid = RunId::from_uuid(row.run_id);
            sqlx::query(
                "UPDATE workflow_tasks SET status = 'ready', next_run_at = NULL, updated_at = $1 \
                 WHERE id = $2",
            )
            .bind(now)
            .bind(tid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            push_event_tx(
                &mut tx,
                rid,
                Some(tid),
                RunEventKind::TaskRetryPromoted,
                serde_json::json!({}),
                now,
            )
            .await?;
            promoted += 1;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(promoted)
    }

    /// 3. Expire pending approvals (serialized with `decide_approval_idempotent` via `FOR UPDATE`).
    ///
    /// Sorted by `(run_id, id)` before `workflow_runs` locks; deadlock
    /// retry as in (1).
    async fn expire_pending_approvals(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), RunStoreError> {
        report.expired_approvals +=
            retry_on_deadlock(|| self.expire_pending_approvals_once(now, limit)).await?;
        Ok(())
    }

    async fn expire_pending_approvals_once(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, RunStoreError> {
        let mut expired = 0;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let mut approvals = sqlx::query_as::<_, ExpiredApprovalRow>(
            "SELECT id, run_id, task_id FROM approval_requests \
             WHERE status = 'pending' AND expires_at <= $1 \
             ORDER BY expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        approvals.sort_by(|a, b| a.run_id.cmp(&b.run_id).then_with(|| a.id.cmp(&b.id)));

        for row in approvals {
            let aid = ApprovalId::from_uuid(row.id);
            let rid = RunId::from_uuid(row.run_id);
            let tid = TaskId::from_uuid(row.task_id);
            sqlx::query(
                "UPDATE approval_requests SET status = 'timed_out', resolved_at = $1 WHERE id = $2",
            )
            .bind(now)
            .bind(aid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            sqlx::query(
                "UPDATE workflow_tasks SET status = 'cancelled', updated_at = $1 \
                 WHERE id = $2 AND status = 'waiting_approval'",
            )
            .bind(now)
            .bind(tid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            sqlx::query(
                "UPDATE workflow_runs SET status = 'timed_out', \
                 status_detail_json = '{\"reason\":\"approval_timed_out\"}'::jsonb, updated_at = $1 \
                 WHERE id = $2 AND status = 'waiting_approval'",
            )
            .bind(now)
            .bind(rid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            push_event_tx(
                &mut tx,
                rid,
                Some(tid),
                RunEventKind::ApprovalTimedOut,
                serde_json::json!({"approval_id": aid}),
                now,
            )
            .await?;
            // Terminal event: the run ended timed out waiting for approval.
            push_event_tx(
                &mut tx,
                rid,
                Some(tid),
                RunEventKind::RunTimedOut,
                serde_json::json!({"reason": "approval_timed_out"}),
                now,
            )
            .await?;
            expired += 1;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(expired)
    }

    /// 4. Enforce run `wall_clock_deadline_at`.
    ///
    /// Candidates are selected without locking; each run is then enforced
    /// in its own transaction with lock order approvals -> tasks -> runs
    /// (the canonical order documented in db.rs), so this sweep cannot
    /// deadlock other writers; deadlock retry as in (1).
    async fn enforce_wall_clock_deadlines(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), RunStoreError> {
        let runs: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workflow_runs WHERE status = ANY($3) \
             AND wall_clock_deadline_at <= $1 ORDER BY wall_clock_deadline_at ASC LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .bind(run_status_values())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        for run_uuid in runs {
            if retry_on_deadlock(|| self.enforce_one_wall_clock_deadline(now, run_uuid)).await? {
                report.timed_out_runs += 1;
            }
        }

        Ok(())
    }

    /// Enforces one wall-clock deadline in a single transaction.
    /// Returns `false` when the run row is locked by another transaction
    /// (skipped; a retry of the whole sweep will revisit it).
    /// Locks in canonical order: approvals -> tasks -> run.
    async fn enforce_one_wall_clock_deadline(
        &self,
        now: DateTime<Utc>,
        run_uuid: Uuid,
    ) -> Result<bool, RunStoreError> {
        let rid = RunId::from_uuid(run_uuid);
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let _approval_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM approval_requests WHERE run_id = $1 AND status = 'pending' FOR UPDATE",
        )
        .bind(rid.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let task_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workflow_tasks WHERE run_id = $1 AND status = ANY($2) FOR UPDATE",
        )
        .bind(rid.as_uuid())
        .bind(task_status_values(&TaskStatus::OPEN))
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        // Update attempts before locking the run (#316): spend recording
        // locks (task, attempt, run), so updating attempts after the run
        // lock would invert that pair and deadlock with it.
        sqlx::query(
            "UPDATE task_attempts SET status = $1, finished_at = $2 WHERE task_id = ANY($3) AND status = $4",
        )
        .bind(AttemptStatus::Cancelled.as_db_str())
        .bind(now)
        .bind(&task_ids)
        .bind(AttemptStatus::Running.as_db_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let locked_run: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workflow_runs WHERE id = $1 AND status = ANY($2) FOR UPDATE SKIP LOCKED",
        )
        .bind(rid.as_uuid())
        .bind(run_status_values())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if locked_run.is_none() {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE workflow_tasks SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, lease_epoch = lease_epoch + 1, updated_at = $1 WHERE run_id = $2 AND status = ANY($3)",
        )
        .bind(now)
        .bind(rid.as_uuid())
        .bind(task_status_values(&TaskStatus::OPEN))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        sqlx::query(
            "UPDATE approval_requests SET status = 'timed_out', resolved_at = $1 WHERE run_id = $2 AND status = 'pending'",
        )
        .bind(now)
        .bind(rid.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        sqlx::query(
            "UPDATE workflow_runs SET status = 'timed_out', status_detail_json = '{\"reason\":\"wall_clock_deadline_exceeded\"}'::jsonb, updated_at = $1 WHERE id = $2",
        )
        .bind(now)
        .bind(rid.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        push_event_tx(
            &mut tx,
            rid,
            None,
            RunEventKind::RunTimedOut,
            serde_json::json!({"reason": "wall_clock_deadline_exceeded"}),
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }
}
