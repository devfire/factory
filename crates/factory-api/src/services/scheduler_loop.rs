//! Multi-replica recurring schedule loop (runs in `factory serve` and
//! `factory dev`). Replicas need no coordination: the store fires each
//! occurrence at most once.

use std::sync::Arc;
use std::time::Duration;

use factory_core::intake::{FireOutcome, ScheduleStore};
use factory_core::ports::Clock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const POLL_INTERVAL: Duration = Duration::from_secs(5);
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

    /// Runs until `cancel` triggers, finishing any firing already in progress.
    pub async fn run_until_cancelled(self, cancel: CancellationToken) {
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                _ = ticker.tick() => self.tick(&cancel).await,
            }
        }
        info!("scheduler drained cleanly");
    }

    /// Fires everything currently due (also callable directly in tests).
    pub async fn tick(&self, cancel: &CancellationToken) {
        let due = match self
            .schedules
            .list_due_schedules(self.clock.now(), BATCH_LIMIT)
            .await
        {
            Ok(due) => due,
            Err(err) => {
                warn!(error = %err, "due schedule scan failed");
                return;
            }
        };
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
                Err(err) => warn!(schedule_id = %id, error = %err, "schedule firing will retry"),
            }
        }
    }
}
