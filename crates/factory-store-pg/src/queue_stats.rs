//! Queue snapshot for operational metrics.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::ports::{QueueStats, QueueStatsStore};

use crate::PgStore;
use crate::db::{map_sqlx_err, run_status_values};

#[async_trait]
impl QueueStatsStore for PgStore {
    async fn queue_stats(&self, now: DateTime<Utc>) -> Result<QueueStats, SharedStoreError> {
        // The ready predicate matches `claim_next_task`; `updated_at` is when a
        // ready task entered the queue. Lease expiry is on the database clock.
        // Both halves use partial indexes on `status`.
        let (ready, oldest_ready_since, active): (i64, Option<DateTime<Utc>>, i64) =
            sqlx::query_as(
                "SELECT COUNT(*), MIN(updated_at), \
                     (SELECT COUNT(*) FROM workflow_tasks \
                      WHERE status = 'running' AND lease_expires_at > NOW()) \
                 FROM workflow_tasks t \
                 WHERE status = 'ready' \
                   AND (quarantined_until IS NULL OR quarantined_until <= $1) \
                   AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.id = t.run_id \
                               AND r.status = ANY($2))",
            )
            .bind(now)
            .bind(run_status_values())
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(QueueStats {
            ready_tasks: count(ready)?,
            // A negative age is replica clock skew: report it as just queued.
            oldest_ready_age: oldest_ready_since
                .and_then(|since| (now - since).to_std().ok())
                .unwrap_or_default(),
            active_leases: count(active)?,
        })
    }
}

fn count(value: i64) -> Result<u64, SharedStoreError> {
    u64::try_from(value).map_err(|e| SharedStoreError::Backend {
        message: format!("negative row count {value}"),
        source: Some(Box::new(e)),
    })
}
