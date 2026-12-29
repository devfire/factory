//! Read-only view of the shared task queue, for operational metrics.

use crate::error::SharedStoreError;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::time::Duration;

/// Deployment-wide queue snapshot; every replica observes the same values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueStats {
    /// Tasks a worker could claim right now.
    pub ready_tasks: u64,
    /// How long the longest-waiting claimable task has been ready; zero when
    /// the queue is empty.
    pub oldest_ready_age: Duration,
    /// Running tasks whose lease has not expired.
    pub active_leases: u64,
}

/// Queue inspection port, separate from `RunStore` so only metrics depend on it.
#[async_trait]
pub trait QueueStatsStore: Send + Sync + 'static {
    async fn queue_stats(&self, now: DateTime<Utc>) -> Result<QueueStats, SharedStoreError>;
}
