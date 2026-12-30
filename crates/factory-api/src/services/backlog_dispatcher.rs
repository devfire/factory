//! Multi-replica prioritised backlog dispatcher loop (runs in `factory serve`
//! and `factory dev`). Resolves git refs outside any DB transaction, then
//! dispatches atomically under `repositories (FOR NO KEY UPDATE)`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use crate::dto::forge_git_ref;
use factory_core::error::RepositoryStoreError;
use factory_core::events::{
    ChangeEvent, ChangeSubscription, ResourceKind, next_wake, sleep_if_due,
};
use factory_core::forge::ForgeConnectApi;
use factory_core::ids::WorkItemId;
use factory_core::intake::{DispatchCandidate, DispatchOutcome, WorkItemStore};
use factory_core::model::RetryPolicy;
use factory_core::ports::Clock;
use factory_core::repository::RepositoryStore;
use tokio::task::{Id, JoinError, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

const MIN_IDLE: Duration = Duration::from_millis(500);
const ERROR_BACKOFF: Duration = Duration::from_secs(5);
const BATCH_LIMIT: u32 = 16;
const MAX_CONCURRENT_DISPATCHES: usize = 4;
const BASE_BACKOFF_SECS: u64 = 5;
const MAX_BACKOFF_SECS: u64 = 600;
/// Safety bound on transient dispatch retries, in attempts. Transient
/// failures are shared-dependency failures (`ForgeError::Api`,
/// `StoreError::Backend` — exactly the `is_transient()` set), so the cause
/// is the forge or the database being down, not this item: at 10 attempts
/// a ~30-minute outage permanently failed every queued item (#317 §4).
/// 1,008 attempts is ~7 days at the capped `MAX_BACKOFF_SECS` interval
/// (full jitter halves the average), so only a multi-day outage — not a
/// half-hour one — can permanently fail an item.
const MAX_TRANSIENT_ERRORS: u32 = 1_008;
/// Whether a transient dispatch failure has used up its retry budget of
/// `MAX_TRANSIENT_ERRORS` attempts and may now fail permanently.
fn transient_attempts_exhausted(dispatch_error_count: u32) -> bool {
    dispatch_error_count.saturating_add(1) >= MAX_TRANSIENT_ERRORS
}

/// Shared jittered backoff (core `RetryPolicy`) for transient dispatch failures.
const BACKOFF_POLICY: RetryPolicy = RetryPolicy {
    max_attempts: MAX_TRANSIENT_ERRORS,
    initial_interval: Duration::from_secs(BASE_BACKOFF_SECS),
    max_interval: Duration::from_secs(MAX_BACKOFF_SECS),
    backoff_multiplier: 2.0,
};

/// The dispatches in progress.
#[derive(Default)]
struct Dispatches {
    tasks: JoinSet<()>,
    running: Vec<(Id, WorkItemId)>,
    /// Finished since the last change or timer. They are left alone until the
    /// next one, so an item that stays listed is not dispatched in a loop.
    /// Nothing need announce such an item, so it sets a retry timer.
    tried: HashSet<WorkItemId>,
}

impl Dispatches {
    fn is_running(&self, item: WorkItemId) -> bool {
        self.running.iter().any(|&(_, running)| running == item)
    }

    fn finished(&mut self, joined: Result<(Id, ()), JoinError>) {
        let task = match joined {
            Ok((task, ())) => task,
            Err(err) => {
                error!(error = %err, "backlog dispatch task panicked");
                err.id()
            }
        };
        if let Some(at) = self.running.iter().position(|&(id, _)| id == task) {
            self.tried.insert(self.running.swap_remove(at).1);
        }
    }
}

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

    /// Runs the dispatch loop until `cancel` triggers, finishing the
    /// dispatches in progress. Sleeps until `changes` reports new work or room
    /// for it, a deferred item falls due, or a dispatch slot frees up. An
    /// item that stays eligible after an attempt is retried after a pause.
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
        let mut dispatches = Dispatches::default();
        let mut delay = self.start_dispatches(&mut dispatches).await;
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                Some(joined) = dispatches.tasks.join_next_with_id() => dispatches.finished(joined),
                () = sleep_if_due(delay) => dispatches.tried.clear(),
                () = next_wake(Some(&mut changes), changes_backlog) => dispatches.tried.clear(),
            }
            delay = self.start_dispatches(&mut dispatches).await;
        }
        while let Some(joined) = dispatches.tasks.join_next_with_id().await {
            dispatches.finished(joined);
        }
        info!("backlog dispatcher drained cleanly");
    }

    /// Fills the free dispatch slots, at most [`MAX_CONCURRENT_DISPATCHES`] in
    /// all, and returns how long to sleep if nothing else happens; `None`
    /// when only a change or a finished dispatch can bring more work. A slow
    /// dispatch holds only its own slot.
    async fn start_dispatches(&self, dispatches: &mut Dispatches) -> Option<Duration> {
        if dispatches.tasks.len() >= MAX_CONCURRENT_DISPATCHES {
            return None;
        }
        // One instant for both queries: an item falling due between two
        // readings would be in neither.
        let now = self.clock.now();
        let candidates = match self
            .work_items
            .list_dispatch_candidates(now, BATCH_LIMIT)
            .await
        {
            Ok(c) => c,
            Err(err) => {
                warn!(error = %err, "backlog candidate scan failed");
                return Some(ERROR_BACKOFF);
            }
        };

        // Eligible, but already tried: locked elsewhere, or a change arrived
        // while it was in flight, or recording its failure did not work.
        let mut retry = None;
        for candidate in candidates {
            if dispatches.tasks.len() >= MAX_CONCURRENT_DISPATCHES {
                break;
            }
            let item = candidate.work_item_id;
            if dispatches.is_running(item) {
                continue;
            }
            if dispatches.tried.contains(&item) {
                retry = Some(ERROR_BACKOFF);
                continue;
            }
            let this = self.clone();
            let task = dispatches
                .tasks
                .spawn(async move { this.dispatch_one(candidate).await });
            dispatches.running.push((task.id(), item));
        }

        let due = match self.work_items.next_dispatch_due(now).await {
            Ok(due) => due.map(|due| due.max(MIN_IDLE)),
            Err(err) => {
                warn!(error = %err, "next dispatch lookup failed");
                Some(ERROR_BACKOFF)
            }
        };
        due.into_iter().chain(retry).min()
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
            Err(RepositoryStoreError::RepositoryNotFound(_)) => {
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
        if transient_attempts_exhausted(candidate.dispatch_error_count) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_outage_does_not_permanently_fail_items_after_ten_attempts() {
        // The 10th attempt permanently failed the item before #317 §4.
        assert!(!transient_attempts_exhausted(9));
        // A ~30-minute outage (~10 attempts) must only defer, however
        // many items share the failure.
        assert!(!transient_attempts_exhausted(99));
        // The safety bound is days at the capped interval, not minutes.
        assert!(transient_attempts_exhausted(MAX_TRANSIENT_ERRORS - 1));
    }
}
