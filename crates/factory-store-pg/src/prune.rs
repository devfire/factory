//! Removal of expired rows, the sweep step with no deadline of its own.
//!
//! An idle worker prunes only about once an hour, so each sweep works through
//! a backlog instead of removing one small batch.

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ports::SweepReport;

use crate::PgStore;
use crate::db::{map_sqlx_err, purge_expired_rows};

/// Rows one delete statement removes.
pub(crate) const PRUNE_BATCH: i64 = 500;
/// Most batches per table in one sweep, which bounds how long a sweep takes.
const MAX_PRUNE_BATCHES: u32 = 20;
/// Completed idempotency keys are replayable for this long, then pruned.
const IDEMPOTENCY_COMPLETED_RETENTION: chrono::Duration = chrono::Duration::days(30);
/// An `in_progress` claim this old never completed; prune it so the key frees up.
const IDEMPOTENCY_ABANDONED_RETENTION: chrono::Duration = chrono::Duration::days(1);
/// Recorded webhook deliveries are retained for 180 days before batched pruning.
const WEBHOOK_DELIVERY_RETENTION: chrono::Duration = chrono::Duration::days(180);

impl PgStore {
    pub(crate) async fn prune_expired(
        &self,
        now: DateTime<Utc>,
        report: &mut SweepReport,
    ) -> Result<(), RunStoreError> {
        let batch = u32::try_from(PRUNE_BATCH).unwrap_or(u32::MAX);
        report.expired_sessions = self.purge_identity_transients_inner(now, batch).await?;
        purge_expired_rows(&self.pool, "trace_signing_keys", "kid", now, batch).await?;
        self.purge_expired_llm_auth_requests_inner(now, batch)
            .await?;
        self.purge_expired_mcp_oauth_requests_inner(now, batch)
            .await?;
        report.pruned_idempotency_keys = in_batches(|| self.prune_idempotency_keys(now)).await?;
        in_batches(|| self.prune_webhook_deliveries(now)).await?;
        in_batches(|| self.prune_schedule_firings(now)).await?;
        in_batches(|| self.prune_task_output(now)).await?;
        in_batches(|| self.prune_trace_spans(now)).await?;
        // The orphan probe is the only sweep step that can scan every
        // `skills` / `run_skills` row, so it runs at most hourly
        // (issue #549): a sweep fires whenever a lease, retry, approval,
        // or deadline is next due, not only once an hour.
        if skill_blob_prune_due(&self.last_skill_blob_prune) {
            report.pruned_skill_blobs = self.prune_skill_blobs(batch).await?;
        }
        Ok(())
    }

    /// Prunes `idempotency_keys` — completed keys past the replay
    /// retention and abandoned `in_progress` claims (a committed claim is
    /// only abandoned if its transaction never completed it; without
    /// pruning it would block the key as `IdempotencyInProgress` forever).
    /// Batched and bounded by `created_at`, mirroring the session purge.
    async fn prune_idempotency_keys(&self, now: DateTime<Utc>) -> Result<u64, RunStoreError> {
        // `checked_sub_signed` overflow: prune nothing rather than everything.
        let Some(completed_before) = now.checked_sub_signed(IDEMPOTENCY_COMPLETED_RETENTION) else {
            return Ok(0);
        };
        let Some(abandoned_before) = now.checked_sub_signed(IDEMPOTENCY_ABANDONED_RETENTION) else {
            return Ok(0);
        };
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
        .bind(PRUNE_BATCH)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    /// Prunes `schedule_firings` older than 30 days in bounded batches. A
    /// schedule's `next_fire_at` only moves forward, so old rows guard nothing.
    async fn prune_schedule_firings(&self, now: DateTime<Utc>) -> Result<u64, RunStoreError> {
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
        .bind(PRUNE_BATCH)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    /// Prunes `webhook_deliveries` older than 180 days in bounded batches.
    async fn prune_webhook_deliveries(&self, now: DateTime<Utc>) -> Result<u64, RunStoreError> {
        let Some(cutoff) = now.checked_sub_signed(WEBHOOK_DELIVERY_RETENTION) else {
            return Ok(0);
        };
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
        .bind(PRUNE_BATCH)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }
}

/// Longest interval between orphan-blob prunes: orphans accumulate
/// slowly, and between passes they cost one unreferenced row each.
const SKILL_BLOB_PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// Whether the hourly orphan-blob prune is due; claiming the slot here
/// keeps concurrent sweeps from all probing at once.
fn skill_blob_prune_due(
    last: &std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
) -> bool {
    let mut guard = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let due = guard.is_none_or(|at| at.elapsed() >= SKILL_BLOB_PRUNE_INTERVAL);
    if due {
        *guard = Some(std::time::Instant::now());
    }
    due
}

/// Repeats `prune` until it removes less than a full batch, and returns how
/// many rows went.
async fn in_batches<F, Fut>(mut prune: F) -> Result<u64, RunStoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<u64, RunStoreError>>,
{
    let mut total = 0;
    for _ in 0..MAX_PRUNE_BATCHES {
        let removed = prune().await?;
        total += removed;
        if removed < PRUNE_BATCH.unsigned_abs() {
            break;
        }
    }
    Ok(total)
}
