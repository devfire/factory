//! The maintenance sweeper of a worker: expired leases, due retries, approval
//! expiry and run deadlines. All are time-based, so it
//! sleeps until the next one is due and re-plans when a run changes. Pruning
//! of expired data rides along, at least once per [`PRUNE_INTERVAL`].

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::WorkerDeps;
use crate::events::{ChangeEvent, ChangeSubscription, EventBus, next_wake};
use crate::ports::{Clock, RunWorkerStore};

/// Least time between sweeps while something stays due, for example because
/// another transaction holds its row.
const MIN_IDLE: Duration = Duration::from_millis(500);
/// Longest time between sweeps. Nothing announces that retained data has
/// aged out.
const PRUNE_INTERVAL: Duration = Duration::from_hours(1);
/// Changes arriving within this long of each other are planned for once.
const REPLAN_COALESCE: Duration = Duration::from_millis(100);

pub(super) struct Sweeper {
    store: Arc<dyn RunWorkerStore>,
    clock: Arc<dyn Clock>,
    changes: ChangeSubscription,
    retry: Duration,
}

impl Sweeper {
    pub(super) fn new(deps: &WorkerDeps, events: &dyn EventBus) -> Self {
        Self {
            store: Arc::clone(&deps.store),
            clock: Arc::clone(&deps.clock),
            changes: events.subscribe(),
            retry: deps
                .config
                .sweep_retry_interval
                .max(Duration::from_millis(10)),
        }
    }

    async fn delay(&self) -> Duration {
        match self.store.next_maintenance_due(self.clock.now()).await {
            Ok(due) => due
                .unwrap_or(PRUNE_INTERVAL)
                .clamp(MIN_IDLE, PRUNE_INTERVAL),
            Err(err) => {
                warn!(error = %err, "next maintenance lookup failed");
                self.retry
            }
        }
    }
}

pub(super) async fn run(mut sweeper: Sweeper, cancel: CancellationToken) {
    // Exposed from the start, so the first failure shows as an increase.
    let failures = metrics::counter!("factory_worker_sweep_failures_total");
    failures.increment(0);
    let mut next = Instant::now();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep_until(next) => {
                let swept = sweeper.store.sweep_maintenance(sweeper.clock.now(), 50).await;
                next = Instant::now() + match swept {
                    Ok(_) => sweeper.delay().await,
                    Err(err) => {
                        failures.increment(1);
                        warn!(error = %err, "maintenance sweep failed");
                        sweeper.retry
                    }
                };
            }
            () = next_wake(Some(&mut sweeper.changes), moves_deadlines) => {
                tokio::time::sleep(REPLAN_COALESCE).await;
                // Only ever earlier: a stream of changes cannot push an
                // already planned sweep back.
                next = next.min(Instant::now() + sweeper.delay().await);
            }
        }
    }
}

/// Every new lease, retry, approval and run is announced as a run change.
fn moves_deadlines(event: &ChangeEvent) -> bool {
    matches!(event, ChangeEvent::Run { .. } | ChangeEvent::Resync)
}
