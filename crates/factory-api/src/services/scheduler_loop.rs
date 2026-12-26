//! Multi-replica recurring schedule loop (runs in `factory serve` and
//! `factory dev`). Replicas need no coordination: the store fires each
//! occurrence at most once.

use std::sync::Arc;
use std::time::Duration;

use factory_core::events::{ChangeEvent, ChangeSubscription, ResourceKind, idle_delay, next_wake};
use factory_core::intake::{FireOutcome, ScheduleStore};
use factory_core::ports::Clock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Bounds how long a missed notification can delay a firing.
const FALLBACK_INTERVAL: Duration = Duration::from_secs(60);
const MIN_IDLE: Duration = Duration::from_millis(500);
const ERROR_BACKOFF: Duration = Duration::from_secs(5);
const BATCH_LIMIT: u32 = 100;

/// Dependencies for the scheduler.
pub struct SchedulerLoop {
    schedules: Arc<dyn ScheduleStore>,
    clock: Arc<dyn Clock>,
}

impl SchedulerLoop {
    #[must_use]
    pub fn new(schedules: Arc<dyn ScheduleStore>, clock: Arc<dyn Clock>) -> Self {
        Self { schedules, clock }
    }

    /// Runs until `cancel` triggers, finishing any firing already in
    /// progress. Sleeps until the next schedule is due or `changes` reports
    /// that one changed.
    pub async fn run_until_cancelled(
        self,
        mut changes: ChangeSubscription,
        cancel: CancellationToken,
    ) {
        while !cancel.is_cancelled() {
            let floor = if self.tick(&cancel).await {
                MIN_IDLE
            } else {
                ERROR_BACKOFF
            };
            let next_due = match self.schedules.next_schedule_due(self.clock.now()).await {
                Ok(due) => due,
                Err(err) => {
                    warn!(error = %err, "next schedule lookup failed");
                    Some(ERROR_BACKOFF)
                }
            };
            // A failed tick leaves its schedules due: back off before any
            // change can wake the loop into them again.
            let pause = if floor == ERROR_BACKOFF {
                floor
            } else {
                Duration::ZERO
            };
            let delay = idle_delay(next_due, floor, FALLBACK_INTERVAL);
            tokio::select! {
                () = cancel.cancelled() => break,
                () = async {
                    tokio::time::sleep(pause).await;
                    tokio::select! {
                        () = tokio::time::sleep(delay.saturating_sub(pause)) => {}
                        () = next_wake(Some(&mut changes), changes_schedules) => {}
                    }
                } => {}
            }
        }
        info!("scheduler drained cleanly");
    }

    /// Fires everything currently due (also callable directly in tests).
    /// Returns `false` when something failed and is still due.
    pub async fn tick(&self, cancel: &CancellationToken) -> bool {
        let due = match self
            .schedules
            .list_due_schedules(self.clock.now(), BATCH_LIMIT)
            .await
        {
            Ok(due) => due,
            Err(err) => {
                warn!(error = %err, "due schedule scan failed");
                return false;
            }
        };
        let mut handled = true;
        for schedule in due {
            if cancel.is_cancelled() {
                break;
            }
            let id = schedule.schedule_id;
            match self
                .schedules
                .fire_schedule(&schedule, self.clock.now())
                .await
            {
                Ok(FireOutcome::Failed { reason, disabled }) => {
                    warn!(schedule_id = %id, %reason, disabled, "schedule failed to fire");
                }
                Ok(outcome) => debug!(schedule_id = %id, ?outcome, "schedule handled"),
                Err(err) => {
                    handled = false;
                    warn!(schedule_id = %id, error = %err, "schedule firing will retry");
                }
            }
        }
        handled
    }
}

fn changes_schedules(event: &ChangeEvent) -> bool {
    matches!(
        event,
        ChangeEvent::Resource {
            resource: ResourceKind::Schedule,
            ..
        } | ChangeEvent::Resync
    )
}
