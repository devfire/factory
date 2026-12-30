//! Retention: drops leaf spans past each tenant's limit. Totals are kept.

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::trace::TraceSettings;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::prune::PRUNE_BATCH;

impl PgStore {
    /// Drops a batch of spans past their tenant's retention and marks their
    /// runs as pruned. Usage totals stay.
    pub(crate) async fn prune_trace_spans(&self, now: DateTime<Utc>) -> Result<u64, RunStoreError> {
        let removed: i64 = sqlx::query_scalar(
            "WITH doomed AS ( \
                 SELECT s.run_id, s.seq FROM tenants t \
                 LEFT JOIN tenant_trace_settings c ON c.tenant_id = t.id \
                 CROSS JOIN LATERAL ( \
                     SELECT run_id, seq FROM trace_spans \
                     WHERE tenant_id = t.id \
                       AND created_at <= $1 - make_interval(days => COALESCE(c.retention_days, $3)) \
                     ORDER BY created_at LIMIT $2 \
                 ) s LIMIT $2 \
             ), removed AS ( \
                 DELETE FROM trace_spans WHERE (run_id, seq) IN (SELECT run_id, seq FROM doomed) \
                 RETURNING run_id \
             ), stamped AS ( \
                 UPDATE run_trace_cursors SET spans_pruned_at = $1 \
                 WHERE run_id IN (SELECT run_id FROM removed) \
             ) \
             SELECT COUNT(*) FROM removed",
        )
        .bind(now)
        .bind(PRUNE_BATCH)
        .bind(i32::try_from(TraceSettings::default().retention_days).unwrap_or(i32::MAX))
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(u64::try_from(removed).unwrap_or(0))
    }
}
