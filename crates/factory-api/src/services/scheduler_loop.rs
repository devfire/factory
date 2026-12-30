//! Multi-replica recurring schedule loop (runs in `factory serve` and
//! `factory dev`). Replicas need no coordination: the store fires each
//! occurrence at most once.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use factory_core::events::{ChangeEvent, ChangeSubscription, ResourceKind, next_wake};
use factory_core::intake::{FireOutcome, ScheduleStore};
use factory_core::ports::Clock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const MIN_IDLE: Duration = Duration::from_millis(500);
const ERROR_BACKOFF: Duration = Duration::from_secs(5);
const MAX_SLEEP_STEP: Duration = Duration::from_secs(60);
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
            let now = self.clock.now();
            let next_due = match self.schedules.next_schedule_due(now).await {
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
            let delay = next_due.map(|due| due.max(floor));
            let target = delay
                .and_then(|d| TimeDelta::from_std(d).ok())
                .and_then(|d| now.checked_add_signed(d));
            tokio::select! {
                () = cancel.cancelled() => break,
                () = async {
                    tokio::time::sleep(pause).await;
                    tokio::select! {
                        () = sleep_until_due(
                            self.clock.as_ref(),
                            delay.map(|delay| delay.saturating_sub(pause)),
                            target,
                        ) => {}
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

/// Sleeps until `target` (wall clock) or `delay` (monotonic), whichever
/// arrives first, capping each `tokio::time::sleep` at [`MAX_SLEEP_STEP`]
/// so a host suspend/resume or wall-clock jump wakes promptly without
/// querying the store. Never resolves when `delay` is `None`.
async fn sleep_until_due(
    clock: &dyn Clock,
    delay: Option<Duration>,
    target: Option<DateTime<Utc>>,
) {
    let Some(mut monotonic_remaining) = delay else {
        return std::future::pending().await;
    };
    loop {
        let remaining = match target {
            Some(target) => {
                let wall_remaining = target
                    .signed_duration_since(clock.now())
                    .to_std()
                    .unwrap_or(Duration::ZERO);
                monotonic_remaining.min(wall_remaining)
            }
            None => monotonic_remaining,
        };
        if remaining.is_zero() {
            return;
        }
        let step = remaining.min(MAX_SLEEP_STEP);
        tokio::time::sleep(step).await;
        monotonic_remaining = monotonic_remaining.saturating_sub(step);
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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use factory_core::error::IntakeStoreError;
    use factory_core::events::{BroadcastEventBus, EventBus};
    use factory_core::identity::AuthContext;
    use factory_core::ids::{RepositoryId, ScheduleId, WorkItemId};
    use factory_core::intake::{
        DueSchedule, Schedule, ScheduleFiring, ScheduleListCursor, SchedulePatch, ScheduleSpec,
    };
    use uuid::Uuid;

    use super::*;

    struct SettableClock(Mutex<DateTime<Utc>>);

    impl SettableClock {
        fn new(initial: DateTime<Utc>) -> Self {
            Self(Mutex::new(initial))
        }

        fn set(&self, now: DateTime<Utc>) {
            *self.0.lock().expect("clock lock poisoned") = now;
        }
    }

    impl Clock for SettableClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.lock().expect("clock lock poisoned")
        }
    }

    struct FakeScheduleStore {
        schedule_id: ScheduleId,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        due_at: DateTime<Utc>,
        next_due_calls: AtomicUsize,
        fired: Mutex<Vec<ScheduleId>>,
    }

    impl FakeScheduleStore {
        fn new(schedule_id: ScheduleId, due_at: DateTime<Utc>) -> Self {
            Self {
                schedule_id,
                tenant_id: Uuid::new_v4(),
                repository_id: RepositoryId::new(),
                due_at,
                next_due_calls: AtomicUsize::new(0),
                fired: Mutex::new(Vec::new()),
            }
        }

        fn next_due_calls(&self) -> usize {
            self.next_due_calls.load(Ordering::SeqCst)
        }

        fn fired_schedules(&self) -> Vec<ScheduleId> {
            self.fired.lock().expect("fired lock poisoned").clone()
        }
    }

    #[async_trait]
    impl ScheduleStore for FakeScheduleStore {
        async fn create_schedule(
            &self,
            _auth: &AuthContext,
            _spec: &ScheduleSpec,
            _now: DateTime<Utc>,
        ) -> Result<Schedule, IntakeStoreError> {
            unimplemented!("unused in scheduler_loop tests")
        }

        async fn list_schedules(
            &self,
            _auth: &AuthContext,
            _repository_id: Option<RepositoryId>,
            _limit: u32,
            _after: Option<ScheduleListCursor>,
        ) -> Result<Vec<Schedule>, IntakeStoreError> {
            unimplemented!("unused in scheduler_loop tests")
        }

        async fn get_schedule(
            &self,
            _auth: &AuthContext,
            _id: ScheduleId,
        ) -> Result<Schedule, IntakeStoreError> {
            unimplemented!("unused in scheduler_loop tests")
        }

        async fn update_schedule(
            &self,
            _auth: &AuthContext,
            _id: ScheduleId,
            _patch: &SchedulePatch,
            _now: DateTime<Utc>,
        ) -> Result<Schedule, IntakeStoreError> {
            unimplemented!("unused in scheduler_loop tests")
        }

        async fn archive_schedule(
            &self,
            _auth: &AuthContext,
            _id: ScheduleId,
            _now: DateTime<Utc>,
        ) -> Result<(), IntakeStoreError> {
            unimplemented!("unused in scheduler_loop tests")
        }

        async fn list_due_schedules(
            &self,
            now: DateTime<Utc>,
            _limit: u32,
        ) -> Result<Vec<DueSchedule>, IntakeStoreError> {
            let already_fired = !self.fired.lock().expect("fired lock poisoned").is_empty();
            if !already_fired && now >= self.due_at {
                Ok(vec![DueSchedule {
                    schedule_id: self.schedule_id,
                    tenant_id: self.tenant_id,
                    repository_id: self.repository_id,
                    scheduled_for: self.due_at,
                    retry_at: None,
                }])
            } else {
                Ok(Vec::new())
            }
        }

        async fn next_schedule_due(
            &self,
            now: DateTime<Utc>,
        ) -> Result<Option<Duration>, IntakeStoreError> {
            self.next_due_calls.fetch_add(1, Ordering::SeqCst);
            let already_fired = !self.fired.lock().expect("fired lock poisoned").is_empty();
            if already_fired {
                Ok(None)
            } else {
                Ok(Some(
                    self.due_at
                        .signed_duration_since(now)
                        .to_std()
                        .unwrap_or(Duration::ZERO),
                ))
            }
        }

        async fn fire_schedule(
            &self,
            due: &DueSchedule,
            _now: DateTime<Utc>,
        ) -> Result<FireOutcome, IntakeStoreError> {
            self.fired
                .lock()
                .expect("fired lock poisoned")
                .push(due.schedule_id);
            Ok(FireOutcome::Enqueued(WorkItemId::new()))
        }

        async fn list_schedule_firings(
            &self,
            _auth: &AuthContext,
            _schedule_id: ScheduleId,
            _limit: u32,
        ) -> Result<Vec<ScheduleFiring>, IntakeStoreError> {
            unimplemented!("unused in scheduler_loop tests")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wakes_promptly_after_wall_clock_jump_without_polling_store() {
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp");
        let due_at = t0 + TimeDelta::hours(9);
        let schedule_id = ScheduleId::new();
        let clock = Arc::new(SettableClock::new(t0));
        let store = Arc::new(FakeScheduleStore::new(schedule_id, due_at));
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();

        let task = tokio::spawn(
            SchedulerLoop::new(store.clone(), clock.clone())
                .run_until_cancelled(bus.subscribe(), cancel.clone()),
        );

        // Let the loop complete its initial tick and enter the 60s sleep step.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(store.next_due_calls(), 1);
        assert_eq!(store.fired_schedules(), Vec::new());

        // Advancing one sleep step before the wall clock jumps must re-check
        // the clock in memory without re-querying `next_schedule_due`.
        tokio::time::advance(MAX_SLEEP_STEP).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(store.next_due_calls(), 1);
        assert_eq!(store.fired_schedules(), Vec::new());

        // Simulate a 9-hour suspend/resume (wall clock jumps, monotonic clock
        // only advances by 2 minutes).
        clock.set(due_at);
        tokio::time::advance(Duration::from_secs(120)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        assert_eq!(store.fired_schedules(), vec![schedule_id]);
        assert_eq!(store.next_due_calls(), 2);

        cancel.cancel();
        task.await.expect("scheduler loop task panicked");
    }

    #[tokio::test(start_paused = true)]
    async fn sleep_until_due_terminates_when_wall_clock_is_frozen() {
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp");
        let clock = SettableClock::new(t0);
        let delay = Duration::from_secs(150);
        let target = Some(t0 + TimeDelta::seconds(150));

        let start = tokio::time::Instant::now();
        sleep_until_due(&clock, Some(delay), target).await;
        assert_eq!(start.elapsed(), delay);
    }
}
