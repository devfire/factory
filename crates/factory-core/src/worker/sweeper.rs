//! The maintenance sweeper of a worker: expired leases, due retries, approval
//! expiry and run deadlines. All are time-based, so with an event bus it
//! sleeps until the next one is due and re-plans when a run changes.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::WorkerDeps;
use crate::events::{ChangeEvent, ChangeSubscription, EventBus, idle_delay, next_wake};
use crate::ports::{Clock, RunWorkerStore};

/// Least time between sweeps while something stays due, for example because
/// another transaction holds its row.
const MIN_IDLE: Duration = Duration::from_millis(500);
/// Changes arriving within this long of each other are planned for once.
const REPLAN_COALESCE: Duration = Duration::from_millis(100);

pub(super) struct Sweeper {
    store: Arc<dyn RunWorkerStore>,
    clock: Arc<dyn Clock>,
    changes: Option<ChangeSubscription>,
    cadence: Duration,
    fallback: Duration,
}

impl Sweeper {
    pub(super) fn new(deps: &WorkerDeps, events: Option<&dyn EventBus>) -> Self {
        Self {
            store: Arc::clone(&deps.store),
            clock: Arc::clone(&deps.clock),
            changes: events.map(EventBus::subscribe),
            cadence: deps.config.sweep_interval.max(Duration::from_millis(10)),
            fallback: deps.config.fallback_interval.max(MIN_IDLE),
        }
    }

    async fn delay(&self) -> Duration {
        if self.changes.is_none() {
            return self.cadence;
        }
        match self.store.next_maintenance_due(self.clock.now()).await {
            Ok(due) => idle_delay(due, MIN_IDLE, self.fallback),
            Err(err) => {
                warn!(error = %err, "next maintenance lookup failed");
                self.cadence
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
                        sweeper.cadence
                    }
                };
            }
            () = next_wake(sweeper.changes.as_mut(), moves_deadlines) => {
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
