mod approvals;
mod artifacts;
mod claim;
mod db;
mod events;
mod failures;
mod fence;
mod identity;
mod identity_admin;
mod identity_helpers;
mod intake;
mod leases;
mod llm_bindings;
mod llm_oauth;
mod llm_providers;
mod llm_run_snapshot;
mod maintenance;
mod mapping;
mod mcp_servers;
mod prune;
mod queries;
mod queue_stats;
mod repositories;
mod retry;
mod run_cancel;
mod runs;
mod skills;
mod spend;
mod task_output;
mod trace_export;
mod traces;
mod transitions;
mod workflow_rows;
mod workflows;

use factory_core::error::SharedStoreError;
use sqlx::PgPool;

use crate::db::map_sqlx_err;
pub use crate::events::{ListenerLiveness, PG_EVENTS_CHANNEL, PgEventBus};

/// PostgreSQL-backed implementation of the run ports and `ArtifactStore`.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
    /// Last orphan-blob prune, shared by every clone: the prune probe is
    /// the most expensive sweep step, so it runs at most once an hour
    /// instead of on every maintenance sweep (issue #549).
    last_skill_blob_prune: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
}

impl PgStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            last_skill_blob_prune: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Runs embedded `SQLx` migrations against the configured PostgreSQL database.
    ///
    /// # Errors
    ///
    /// Returns `SharedStoreError::Backend` wrapping the migration error when the
    /// embedded migrations fail to run against the configured database.
    pub async fn migrate(&self) -> Result<(), SharedStoreError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| SharedStoreError::Backend {
                message: format!("database migration failed: {e}"),
                source: Some(Box::new(e)),
            })
    }

    /// Counts tenant rows (used by the `--allow-local-repos` startup gate).
    ///
    /// # Errors
    ///
    /// Returns `SharedStoreError` when the count query fails.
    pub async fn count_tenants(&self) -> Result<i64, SharedStoreError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)
    }

    /// Lightweight connectivity check for `/readyz`.
    ///
    /// # Errors
    ///
    /// Returns `SharedStoreError` when the `SELECT 1` connectivity probe fails,
    /// for example because the database is unreachable.
    pub async fn ping(&self) -> Result<(), SharedStoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}
