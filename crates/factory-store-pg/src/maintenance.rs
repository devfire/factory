use std::str::FromStr;

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::identity::IdentityStore;
use factory_core::ids::{ApprovalId, RunId, TaskId};
use factory_core::mcp::McpOAuthFlowStore as _;
use factory_core::model::{AttemptStatus, IdempotencyPolicy, RunStatus};
use factory_core::ports::SweepReport;
use uuid::Uuid;

use crate::PgStore;
use crate::db::{due_in, is_retryable_store_error, map_sqlx_err, push_event_tx, set_run_status_tx};
use crate::mapping::{DueTaskRow, ExpiredApprovalRow, ExpiredLeaseRow};

/// Completed idempotency keys are replayable for this long, then pruned.
const IDEMPOTENCY_COMPLETED_RETENTION: chrono::Duration = chrono::Duration::days(30);
/// An `in_progress` claim this old never completed; prune it so the key frees up.
const IDEMPOTENCY_ABANDONED_RETENTION: chrono::Duration = chrono::Duration::days(1);
/// Recorded webhook deliveries are retained for 180 days before batched pruning.
const WEBHOOK_DELIVERY_RETENTION: chrono::Duration = chrono::Duration::days(180);

impl PgStore {
    pub(crate) async fn sweep_maintenance_impl(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, StoreError> {
        let limit = i64::from(batch_limit.clamp(1, 500));
        let mut report = SweepReport::default();

        self.reclaim_expired_leases(now, limit, &mut report).await?;
        self.promote_due_retries(now, limit, &mut report).await?;
        self.expire_pending_approvals(now, limit, &mut report)
            .await?;
        self.enforce_wall_clock_deadlines(now, limit, &mut report)
            .await?;
        report.expired_sessions = self.purge_identity_transients(now, batch_limit).await?;
        self.purge_expired_llm_auth_requests_impl(now, batch_limit)
            .await?;
        self.purge_expired_mcp_oauth_requests(now, batch_limit)
            .await?;
        report.pruned_idempotency_keys = self.prune_idempotency_keys(now, limit).await?;
        self.prune_webhook_deliveries(now, limit).await?;
        self.prune_schedule_firings(now, limit).await?;
        self.prune_task_output(now, limit).await?;
        report.pruned_skill_blobs = self.prune_skill_blobs(batch_limit).await?;

        Ok(report)
    }

    /// The earliest time any time-based sweep step has work. The predicates
    /// mirror the steps of [`Self::sweep_maintenance_impl`]; `LEAST` skips
    /// the `NULL` of a step with nothing scheduled.
    pub(crate) async fn next_maintenance_due_impl(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<std::time::Duration>, StoreError> {
        let millis: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM LEAST( \
                 (SELECT MIN(lease_expires_at) - NOW() FROM workflow_tasks \
                  WHERE status = 'running'), \
                 (SELECT MIN(next_run_at) - $1 FROM workflow_tasks t \
                  WHERE status = 'retry_scheduled' \
                    AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.id = t.run_id \
                                AND r.status IN ('pending', 'running', 'waiting_approval'))), \
                 (SELECT MIN(expires_at) - $1 FROM approval_requests WHERE status = 'pending'), \
                 (SELECT MIN(wall_clock_deadline_at) - $1 FROM workflow_runs \
                  WHERE status IN ('pending', 'running', 'waiting_approval')) \
             )) * 1000)::BIGINT",
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(due_in(millis))
    }

    /// Step 5: prune `idempotency_keys` — completed keys past the replay
    /// retention and abandoned `in_progress` claims (a committed claim is
    /// only abandoned if its transaction never completed it; without
    /// pruning it would block the key as `IdempotencyInProgress` forever).
    /// Batched and bounded by `created_at`, mirroring the session purge.
    async fn prune_idempotency_keys(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, StoreError> {
        // `checked_sub_signed` overflow: prune nothing rather than everything.
        let Some(completed_before) = now.checked_sub_signed(IDEMPOTENCY_COMPLETED_RETENTION) else {
            return Ok(0);
        };
        let Some(abandoned_before) = now.checked_sub_signed(IDEMPOTENCY_ABANDONED_RETENTION) else {
            return Ok(0);
        };
        let clamped = limit.clamp(1, 500);
        let res = sqlx::query(
            "DELETE FROM idempotency_keys \
             WHERE (scope, key) IN ( \
                 SELECT scope, key FROM idempotency_keys \
                 WHERE (state = 'completed' AND created_at <= $1) \
                    OR (state = 'in_progress' AND created_at <= $2) \
                 ORDER BY created_at ASC \
                 LIMIT $3 \
             )",
        )
        .bind(completed_before)
        .bind(abandoned_before)
        .bind(clamped)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    /// Prunes `schedule_firings` older than 30 days in bounded batches. A
    /// schedule's `next_fire_at` only moves forward, so old rows guard nothing.
    async fn prune_schedule_firings(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, StoreError> {
        let Some(cutoff) = now.checked_sub_signed(chrono::TimeDelta::days(30)) else {
            return Ok(0);
        };
        let res = sqlx::query(
            "DELETE FROM schedule_firings \
             WHERE (schedule_id, scheduled_for) IN ( \
                 SELECT schedule_id, scheduled_for FROM schedule_firings \
                 WHERE fired_at <= $1 ORDER BY fired_at ASC LIMIT $2 \
             )",
        )
        .bind(cutoff)
        .bind(limit.clamp(1, 500))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    /// Prunes `webhook_deliveries` older than 180 days in bounded batches.
    async fn prune_webhook_deliveries(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, StoreError> {
        let Some(cutoff) = now.checked_sub_signed(WEBHOOK_DELIVERY_RETENTION) else {
            return Ok(0);
        };
        let clamped = limit.clamp(1, 500);
        let res = sqlx::query(
            "DELETE FROM webhook_deliveries \
             WHERE (source_scope, delivery_id) IN ( \
                 SELECT source_scope, delivery_id FROM webhook_deliveries \
                 WHERE received_at <= $1 \
                 ORDER BY received_at ASC \
                 LIMIT $2 \
             )",
        )
        .bind(cutoff)
        .bind(clamped)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    /// 1. Reclaim expired running leases (`SKIP LOCKED` across active-active replicas).
    ///
    /// Expiry is judged by the database clock; `now` only stamps the records.
    ///
    /// Rows are re-ordered by `(run_id, id)` before acquiring
    /// `workflow_runs` locks (via `push_event_tx` / `set_run_status_tx`),
    /// so concurrent sweeps cannot deadlock on run locks in timestamp
    /// order; deadlock/serialization failures (40P01 / 40001) retry
    /// the whole batch up to 3 times.
    async fn reclaim_expired_leases(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut attempt: u8 = 0;
        loop {
            let snapshot = *report;
            match self.reclaim_expired_leases_once(now, limit, report).await {
                Ok(()) => {
                    // Counted at commit: a later sweep step may still fail.
                    metrics::counter!("factory_leases_reclaimed_total", "action" => "requeued")
                        .increment(report.reclaimed_ready - snapshot.reclaimed_ready);
                    metrics::counter!("factory_leases_reclaimed_total", "action" => "outcome_unknown")
                        .increment(report.marked_outcome_unknown - snapshot.marked_outcome_unknown);
                    return Ok(());
                }
                Err(err) if attempt < 2 && is_retryable_store_error(&err) => {
                    *report = snapshot;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn reclaim_expired_leases_once(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let mut expired = sqlx::query_as::<_, ExpiredLeaseRow>(
            "SELECT id, run_id, idempotency_policy FROM workflow_tasks \
             WHERE status = 'running' AND lease_expires_at <= NOW() \
             ORDER BY lease_expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        // Canonical lock order for `workflow_runs`: `(run_id, id)`.
        expired.sort_by(|a, b| a.run_id.cmp(&b.run_id).then_with(|| a.id.cmp(&b.id)));

        for row in expired {
            let tid = TaskId::from_uuid(row.id);
            let rid = RunId::from_uuid(row.run_id);
            let policy = IdempotencyPolicy::from_str(row.idempotency_policy.as_str())?;

            sqlx::query(
                "UPDATE task_attempts SET status = $1, finished_at = $2 \
                 WHERE task_id = $3 AND status = $4",
            )
            .bind(AttemptStatus::LeaseExpired.as_db_str())
            .bind(now)
            .bind(tid.as_uuid())
            .bind(AttemptStatus::Running.as_db_str())
            .execute(&mut *tx)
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
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            if requires_reconciliation {
                set_run_status_tx(
                    &mut tx,
                    rid,
                    &RunStatus::Failed {
                        error_code: "OutcomeUnknown".to_owned(),
                        message: "lease expired on non-idempotent task".to_owned(),
                    },
                    now,
                )
                .await?;
                push_event_tx(
                    &mut tx,
                    rid,
                    Some(tid),
                    "TaskOutcomeUnknown",
                    serde_json::json!({}),
                    now,
                )
                .await?;
                report.marked_outcome_unknown += 1;
            } else {
                push_event_tx(
                    &mut tx,
                    rid,
                    Some(tid),
                    "TaskLeaseExpired",
                    serde_json::json!({"action": "requeued_ready"}),
                    now,
                )
                .await?;
                report.reclaimed_ready += 1;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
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
    ) -> Result<(), StoreError> {
        let mut attempt: u8 = 0;
        loop {
            let snapshot = *report;
            match self.promote_due_retries_once(now, limit, report).await {
                Ok(()) => return Ok(()),
                Err(err) if attempt < 2 && is_retryable_store_error(&err) => {
                    *report = snapshot;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn promote_due_retries_once(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let mut due = sqlx::query_as::<_, DueTaskRow>(
            "SELECT id, run_id FROM workflow_tasks t \
             WHERE status = 'retry_scheduled' AND next_run_at <= $1 \
               AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.id = t.run_id \
                           AND r.status IN ('pending', 'running', 'waiting_approval')) \
             ORDER BY next_run_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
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
                "TaskRetryPromoted",
                serde_json::json!({}),
                now,
            )
            .await?;
            report.promoted_retries += 1;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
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
    ) -> Result<(), StoreError> {
        let mut attempt: u8 = 0;
        loop {
            let snapshot = *report;
            match self.expire_pending_approvals_once(now, limit, report).await {
                Ok(()) => return Ok(()),
                Err(err) if attempt < 2 && is_retryable_store_error(&err) => {
                    *report = snapshot;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn expire_pending_approvals_once(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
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
                "ApprovalTimedOut",
                serde_json::json!({"approval_id": aid}),
                now,
            )
            .await?;
            report.expired_approvals += 1;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    /// 4. Enforce run `wall_clock_deadline_at`.
    ///
    /// Candidates are selected without locking; each run is then enforced
    /// in its own transaction with lock order approvals -> tasks -> runs
    /// (the canonical order documented in db.rs), so this sweep cannot
    /// deadlock other writers. Deadlock/serialization failures (40P01 /
    /// 40001) retry up to 3 times.
    async fn enforce_wall_clock_deadlines(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let runs: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workflow_runs WHERE status IN ('pending', 'running', 'waiting_approval') \
             AND wall_clock_deadline_at <= $1 ORDER BY wall_clock_deadline_at ASC LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        for run_uuid in runs {
            let mut attempt: u8 = 0;
            loop {
                match self.enforce_one_wall_clock_deadline(now, run_uuid).await {
                    Ok(false) => break,
                    Ok(true) => {
                        report.timed_out_runs += 1;
                        break;
                    }
                    Err(err) if attempt < 2 && is_retryable_store_error(&err) => {
                        attempt += 1;
                    }
                    Err(err) => return Err(err),
                }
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
    ) -> Result<bool, StoreError> {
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
            "SELECT id FROM workflow_tasks WHERE run_id = $1 AND status IN ('blocked', 'ready', 'running', 'waiting_approval', 'retry_scheduled') FOR UPDATE",
        )
        .bind(rid.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let locked_run: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workflow_runs WHERE id = $1 AND status IN ('pending', 'running', 'waiting_approval') FOR UPDATE SKIP LOCKED",
        )
        .bind(rid.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if locked_run.is_none() {
            return Ok(false);
        }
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
        sqlx::query(
            "UPDATE workflow_tasks SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, lease_epoch = lease_epoch + 1, updated_at = $1 WHERE run_id = $2 AND status IN ('blocked', 'ready', 'running', 'waiting_approval', 'retry_scheduled')",
        )
        .bind(now)
        .bind(rid.as_uuid())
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
            "RunTimedOut",
            serde_json::json!({"reason": "wall_clock_deadline_exceeded"}),
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }
}
