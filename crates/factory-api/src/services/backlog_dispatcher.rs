//! Multi-replica prioritised backlog dispatcher loop (runs in `factory serve`
//! and `factory dev`). Resolves git refs outside any DB transaction, then
//! dispatches atomically under `repositories (FOR NO KEY UPDATE)`.

use std::sync::Arc;
use std::time::Duration;

use factory_core::error::StoreError;
use factory_core::forge::ForgeConnectApi;
use factory_core::intake::{DispatchCandidate, DispatchOutcome, WorkItemStore};
use factory_core::ports::Clock;
use factory_core::repository::RepositoryStore;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::dto::forge_git_ref;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const BATCH_LIMIT: u32 = 16;
const MAX_CONCURRENT_DISPATCHES: usize = 4;
const BASE_BACKOFF_SECS: u64 = 5;
const MAX_BACKOFF_SECS: u64 = 600;
const MAX_TRANSIENT_ERRORS: u32 = 10;

/// Dependencies for [`BacklogDispatcher`].
#[derive(Clone)]
pub struct BacklogDispatcher {
    work_items: Arc<dyn WorkItemStore>,
    repositories: Arc<dyn RepositoryStore>,
    forge: Option<Arc<dyn ForgeConnectApi>>,
    clock: Arc<dyn Clock>,
}

impl BacklogDispatcher {
    #[must_use]
    pub fn new(
        work_items: Arc<dyn WorkItemStore>,
        repositories: Arc<dyn RepositoryStore>,
        forge: Option<Arc<dyn ForgeConnectApi>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            work_items,
            repositories,
            forge,
            clock,
        }
    }

    /// Runs the dispatch loop until `cancel` triggers, then drains in-flight
    /// dispatch tasks cleanly.
    pub async fn run_until_cancelled(self, cancel: CancellationToken) {
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DISPATCHES));
        let mut join_set: JoinSet<()> = JoinSet::new();
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            while let Some(joined) = join_set.try_join_next() {
                if let Err(err) = joined {
                    error!(error = %err, "backlog dispatch task panicked");
                }
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }

            if self.forge.is_none() {
                continue;
            }
            let candidates = match self
                .work_items
                .list_dispatch_candidates(self.clock.now(), BATCH_LIMIT)
                .await
            {
                Ok(c) => c,
                Err(err) => {
                    warn!(error = %err, "backlog candidate scan failed");
                    continue;
                }
            };

            for candidate in candidates {
                let permit = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = Arc::clone(&semaphore).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let dispatcher = self.clone();
                join_set.spawn(async move {
                    let _permit = permit;
                    dispatcher.dispatch_one(candidate).await;
                });
            }
        }

        while let Some(joined) = join_set.join_next().await {
            if let Err(err) = joined {
                error!(error = %err, "backlog dispatch task panicked during drain");
            }
        }
        info!("backlog dispatcher drained cleanly");
    }

    /// Processes a single candidate (also callable directly in tests).
    pub async fn dispatch_one(&self, candidate: DispatchCandidate) {
        let now = self.clock.now();
        let Some(forge) = self.forge.as_deref() else {
            return;
        };
        let git_ref = match forge_git_ref(&candidate.target_ref) {
            Ok(r) => r,
            Err(err) => {
                self.fail_permanent(&candidate, &err.to_string(), now).await;
                return;
            }
        };
        let grant = match self
            .repositories
            .repository_grant(candidate.tenant_id, candidate.repository_id)
            .await
        {
            Ok(grant) => grant,
            Err(StoreError::RepositoryNotFound(_)) => {
                self.fail_permanent(&candidate, "repository archived or disconnected", now)
                    .await;
                return;
            }
            Err(err) => {
                self.defer_transient(&candidate, &err.to_string(), now)
                    .await;
                return;
            }
        };

        // Resolve commit OUTSIDE any database transaction.
        let commit_sha = match forge.resolve_commit(&grant, &git_ref).await {
            Ok(sha) => sha,
            Err(err) if err.is_transient() => {
                self.defer_transient(&candidate, &err.to_string(), now)
                    .await;
                return;
            }
            Err(err) => {
                self.fail_permanent(&candidate, &err.to_string(), now).await;
                return;
            }
        };

        match self
            .work_items
            .dispatch_work_item(&candidate, &commit_sha, self.clock.now())
            .await
        {
            Ok(DispatchOutcome::Dispatched(run_id)) => {
                metrics::counter!("factory_backlog_dispatched_total", "outcome" => "dispatched")
                    .increment(1);
                info!(work_item_id = %candidate.work_item_id, %run_id, "dispatched work item");
            }
            Ok(DispatchOutcome::AtCapacity) => {
                metrics::counter!("factory_backlog_dispatched_total", "outcome" => "at_capacity")
                    .increment(1);
            }
            Ok(DispatchOutcome::Skipped) => {}
            Ok(DispatchOutcome::FailedPermanent { reason }) => {
                metrics::counter!("factory_backlog_dispatched_total", "outcome" => "failed")
                    .increment(1);
                warn!(work_item_id = %candidate.work_item_id, %reason, "work item dispatch failed permanently");
            }
            Err(err) if err.is_transient() => {
                self.defer_transient(&candidate, &err.to_string(), self.clock.now())
                    .await;
            }
            Err(err) => {
                // Non-transient run-creation failure (archived workflow, missing
                // default workflow, unconnected MCP server, etc.): fail cleanly
                // instead of spinning every tick.
                self.fail_permanent(&candidate, &err.to_string(), self.clock.now())
                    .await;
            }
        }
    }

    async fn defer_transient(
        &self,
        candidate: &DispatchCandidate,
        reason: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        if candidate.dispatch_error_count.saturating_add(1) >= MAX_TRANSIENT_ERRORS {
            self.fail_permanent(
                candidate,
                &format!("dispatch failed after {MAX_TRANSIENT_ERRORS} attempts: {reason}"),
                now,
            )
            .await;
            return;
        }
        let delay = jittered_backoff(candidate.dispatch_error_count);
        let next_at =
            now + chrono::Duration::from_std(delay).unwrap_or(chrono::Duration::seconds(30));
        metrics::counter!("factory_backlog_dispatched_total", "outcome" => "deferred").increment(1);
        if let Err(err) = self
            .work_items
            .defer_dispatch_retry(
                candidate.tenant_id,
                candidate.work_item_id,
                next_at,
                reason,
                now,
            )
            .await
        {
            warn!(work_item_id = %candidate.work_item_id, error = %err, "failed to defer dispatch retry");
        }
    }

    async fn fail_permanent(
        &self,
        candidate: &DispatchCandidate,
        reason: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        metrics::counter!("factory_backlog_dispatched_total", "outcome" => "failed").increment(1);
        if let Err(err) = self
            .work_items
            .fail_dispatch_permanent(candidate.tenant_id, candidate.work_item_id, reason, now)
            .await
        {
            warn!(work_item_id = %candidate.work_item_id, error = %err, "failed to mark dispatch permanent failure");
        }
    }
}

fn jittered_backoff(error_count: u32) -> Duration {
    let shift = error_count.min(10);
    let ceiling = u32::try_from(
        BASE_BACKOFF_SECS
            .saturating_mul(1_u64 << shift)
            .min(MAX_BACKOFF_SECS),
    )
    .unwrap_or(u32::MAX);
    let raw = u32::try_from(Uuid::new_v4().as_u128() & 0xFFFF_FFFF).unwrap_or(0);
    let unit = f64::from(raw) / f64::from(u32::MAX);
    let secs = (f64::from(ceiling) * unit).max(1.0);
    Duration::from_secs_f64(secs)
}
