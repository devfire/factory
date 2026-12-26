//! Multi-replica prioritised backlog dispatcher loop (runs in `factory serve`
//! and `factory dev`). Resolves git refs outside any DB transaction, then
//! dispatches atomically under `repositories (FOR NO KEY UPDATE)`.

use std::sync::Arc;
use std::time::Duration;

use crate::dto::forge_git_ref;
use factory_core::error::StoreError;
use factory_core::events::{ChangeEvent, ChangeSubscription, ResourceKind, idle_delay, next_wake};
use factory_core::forge::ForgeConnectApi;
use factory_core::intake::{DispatchCandidate, DispatchOutcome, WorkItemStore};
use factory_core::model::RetryPolicy;
use factory_core::ports::Clock;
use factory_core::repository::RepositoryStore;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// Bounds how long a missed notification can delay a dispatch.
const FALLBACK_INTERVAL: Duration = Duration::from_secs(60);
const MIN_IDLE: Duration = Duration::from_millis(500);
const ERROR_BACKOFF: Duration = Duration::from_secs(5);
const BATCH_LIMIT: u32 = 16;
const MAX_CONCURRENT_DISPATCHES: usize = 4;
const BASE_BACKOFF_SECS: u64 = 5;
const MAX_BACKOFF_SECS: u64 = 600;
const MAX_TRANSIENT_ERRORS: u32 = 10;
/// Shared jittered backoff (core `RetryPolicy`) for transient dispatch failures.
const BACKOFF_POLICY: RetryPolicy = RetryPolicy {
    max_attempts: MAX_TRANSIENT_ERRORS,
    initial_interval: Duration::from_secs(BASE_BACKOFF_SECS),
    max_interval: Duration::from_secs(MAX_BACKOFF_SECS),
    backoff_multiplier: 2.0,
};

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

    /// Runs the dispatch loop until `cancel` triggers, finishing the round in
    /// progress. Sleeps until `changes` reports new work or room for it, or a
    /// deferred item falls due.
    pub async fn run_until_cancelled(
        self,
        mut changes: ChangeSubscription,
        cancel: CancellationToken,
    ) {
        if self.forge.is_none() {
            // Nothing can be dispatched without resolving refs.
            cancel.cancelled().await;
            return;
        }
        while !cancel.is_cancelled() {
            let delay = self.dispatch_round(&cancel).await;
            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(delay) => {}
                () = next_wake(Some(&mut changes), changes_backlog) => {}
            }
        }
        info!("backlog dispatcher drained cleanly");
    }

    /// Dispatches one batch, at most [`MAX_CONCURRENT_DISPATCHES`] at a time,
    /// and returns how long to sleep if nothing changes. A round completes
    /// before the next scan, so no item is dispatched twice concurrently.
    async fn dispatch_round(&self, cancel: &CancellationToken) -> Duration {
        let candidates = match self
            .work_items
            .list_dispatch_candidates(self.clock.now(), BATCH_LIMIT)
            .await
        {
            Ok(c) => c,
            Err(err) => {
                warn!(error = %err, "backlog candidate scan failed");
                return ERROR_BACKOFF;
            }
        };

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DISPATCHES));
        let mut round: JoinSet<()> = JoinSet::new();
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
            round.spawn(async move {
                let _permit = permit;
                dispatcher.dispatch_one(candidate).await;
            });
        }
        while let Some(joined) = round.join_next().await {
            if let Err(err) = joined {
                error!(error = %err, "backlog dispatch task panicked");
            }
        }

        match self.work_items.next_dispatch_due(self.clock.now()).await {
            Ok(due) => idle_delay(due, MIN_IDLE, FALLBACK_INTERVAL),
            Err(err) => {
                warn!(error = %err, "next dispatch lookup failed");
                ERROR_BACKOFF
            }
        }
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
                // Non-transient run-creation failure (archived workflow,
                // unconnected MCP server, etc.): fail cleanly instead of
                // spinning every tick.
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
        let delay = BACKOFF_POLICY.next_delay(candidate.dispatch_error_count + 1);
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

/// Whether a change may have queued work or made room for it.
fn changes_backlog(event: &ChangeEvent) -> bool {
    matches!(
        event,
        ChangeEvent::WorkItem { .. }
            | ChangeEvent::CapacityFreed
            | ChangeEvent::Resource {
                resource: ResourceKind::Repository,
                ..
            }
            | ChangeEvent::Resync
    )
}
