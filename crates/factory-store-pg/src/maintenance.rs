use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{ApprovalId, RunId, TaskId};
use factory_core::model::{AttemptStatus, IdempotencyPolicy, RunStatus};
use factory_core::ports::SweepReport;
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx};
use crate::mapping::{DueTaskRow, ExpiredApprovalRow, ExpiredLeaseRow, encode_run_status};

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

        Ok(report)
    }

    /// 1. Reclaim expired running leases (`SKIP LOCKED` across active-active replicas).
    async fn reclaim_expired_leases(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let expired = sqlx::query_as::<_, ExpiredLeaseRow>(
            "SELECT id, run_id, idempotency_policy FROM workflow_tasks \
             WHERE status = 'running' AND lease_expires_at <= $1 \
             ORDER BY lease_expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for row in expired {
            let tid = TaskId::from_uuid(row.id);
            let rid = RunId::from_uuid(row.run_id);
            let policy = IdempotencyPolicy::try_from(row.idempotency_policy.as_str())?;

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
                let (st, detail) = encode_run_status(&RunStatus::Failed {
                    error_code: "OutcomeUnknown".to_owned(),
                    message: "lease expired on non-idempotent task".to_owned(),
                });
                sqlx::query(
                    "UPDATE workflow_runs SET status = $1, status_detail_json = $2, updated_at = $3 \
                     WHERE id = $4",
                )
                .bind(st)
                .bind(detail)
                .bind(now)
                .bind(rid.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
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
    async fn promote_due_retries(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let due = sqlx::query_as::<_, DueTaskRow>(
            "SELECT id, run_id FROM workflow_tasks \
             WHERE status = 'retry_scheduled' AND next_run_at <= $1 \
             ORDER BY next_run_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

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
    async fn expire_pending_approvals(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let approvals = sqlx::query_as::<_, ExpiredApprovalRow>(
            "SELECT id, run_id, task_id FROM approval_requests \
             WHERE status = 'pending' AND expires_at <= $1 \
             ORDER BY expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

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
    async fn enforce_wall_clock_deadlines(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        report: &mut SweepReport,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let runs: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workflow_runs WHERE status IN ('pending', 'running', 'waiting_approval') \
             AND wall_clock_deadline_at <= $1 ORDER BY wall_clock_deadline_at ASC \
             FOR UPDATE SKIP LOCKED LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for run_uuid in runs {
            let rid = RunId::from_uuid(run_uuid);
            sqlx::query(
                "UPDATE workflow_runs SET status = 'timed_out', \
                 status_detail_json = '{\"reason\":\"wall_clock_deadline_exceeded\"}'::jsonb, \
                 updated_at = $1 WHERE id = $2",
            )
            .bind(now)
            .bind(rid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            sqlx::query(
                "UPDATE workflow_tasks SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, \
                 lease_epoch = lease_epoch + 1, updated_at = $1 \
                 WHERE run_id = $2 AND status IN ('blocked', 'ready', 'running', 'waiting_approval', 'retry_scheduled')",
            )
            .bind(now)
            .bind(rid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            sqlx::query(
                "UPDATE approval_requests SET status = 'timed_out', resolved_at = $1 \
                 WHERE run_id = $2 AND status = 'pending'",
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
            report.timed_out_runs += 1;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
