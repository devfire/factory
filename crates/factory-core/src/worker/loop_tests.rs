use super::*;
use crate::error::{HarnessError, HarnessErrorKind};
use crate::ids::{AttemptId, ExternalExecutionId, LeaseEpoch, Sha256Hex, StateName, TaskId};
use crate::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, HarnessRequest, TaskAttempt, TaskOutcome,
};
use crate::ports::{CompleteTaskTransition, FailTaskTransition, ScheduleRetryTransition};
use crate::test_support::{FixedClock, StubArtifacts, StubRunStore, test_claimed_task};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const SUCCEED_YAML: &str =
    "version: \"1\"\nname: test\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

enum ClaimStep {
    TransientErr,
    Task { panic_on_complete: bool },
    CancelAndEmpty,
}

struct FlakyStore {
    steps: Mutex<VecDeque<ClaimStep>>,
    panic_task_ids: Mutex<Vec<TaskId>>,
    claim_calls: AtomicUsize,
    completed_count: AtomicUsize,
    attempts_finished_cancelled: AtomicUsize,
    retries_scheduled: AtomicUsize,
    tasks_failed: AtomicUsize,
    last_spend_micros: Mutex<i64>,
    workflow_yaml: String,
    state_name: String,
    cancel: CancellationToken,
    now: DateTime<Utc>,
}

impl FlakyStore {
    fn new(steps: Vec<ClaimStep>, cancel: CancellationToken, now: DateTime<Utc>) -> Self {
        Self {
            steps: Mutex::new(steps.into()),
            panic_task_ids: Mutex::new(Vec::new()),
            claim_calls: AtomicUsize::new(0),
            completed_count: AtomicUsize::new(0),
            attempts_finished_cancelled: AtomicUsize::new(0),
            retries_scheduled: AtomicUsize::new(0),
            tasks_failed: AtomicUsize::new(0),
            last_spend_micros: Mutex::new(0),
            workflow_yaml: SUCCEED_YAML.to_owned(),
            state_name: "Done".to_owned(),
            cancel,
            now,
        }
    }

    fn make_claimed(&self, worker_id: &WorkerId, panic_on_complete: bool) -> ClaimedTask {
        let mut claimed = test_claimed_task(self.now);
        if panic_on_complete {
            self.panic_task_ids.lock().unwrap().push(claimed.task.id);
        }
        claimed.run.workflow_yaml = self.workflow_yaml.clone();
        claimed.run.workflow_sha256 = Sha256Hex::digest_bytes(self.workflow_yaml.as_bytes());
        claimed.task.state_name = StateName::parse(&self.state_name).unwrap();
        claimed.task.lease_owner = Some(worker_id.clone());
        claimed.task.lease_expires_at = Some(self.now + chrono::Duration::seconds(60));
        claimed.lease_owner = worker_id.clone();
        claimed
    }
}

#[async_trait]
impl StubRunStore for FlakyStore {
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        _lease_ttl: Duration,
        _now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        self.claim_calls.fetch_add(1, Ordering::SeqCst);
        let next = self.steps.lock().unwrap().pop_front();
        match next {
            Some(ClaimStep::TransientErr) => Err(StoreError::Backend {
                message: "transient db blip".to_owned(),
                source: None,
            }),
            Some(ClaimStep::Task { panic_on_complete }) => {
                Ok(Some(self.make_claimed(worker_id, panic_on_complete)))
            }
            Some(ClaimStep::CancelAndEmpty) | None => {
                self.cancel.cancel();
                Ok(None)
            }
        }
    }

    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        _now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let should_panic = self
            .panic_task_ids
            .lock()
            .unwrap()
            .contains(&transition.fence.task_id);
        assert!(!should_panic, "simulated worker task panic");
        tokio::task::yield_now().await;
        self.completed_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn sweep_maintenance(
        &self,
        _now: DateTime<Utc>,
        _batch_limit: u32,
    ) -> Result<SweepReport, StoreError> {
        Ok(SweepReport::default())
    }

    async fn renew_lease(
        &self,
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        _: Duration,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        external_id: &ExternalExecutionId,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id,
            attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        cost: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        *self.last_spend_micros.lock().unwrap() = cost.as_micros();
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        _: AttemptId,
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        status: AttemptStatus,
        _: Option<i32>,
        _: Option<AttemptErrorKind>,
        _: Option<uuid::Uuid>,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        if status == AttemptStatus::Cancelled {
            self.attempts_finished_cancelled
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    async fn fail_task_fenced(
        &self,
        _: FailTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.tasks_failed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn schedule_retry_fenced(
        &self,
        _: ScheduleRetryTransition,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.retries_scheduled.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct StubHarness;
#[async_trait]
impl HarnessRunner for StubHarness {
    async fn execute(
        &self,
        _: HarnessRequest,
        _: Instant,
        _: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        unimplemented!()
    }
}

struct AwaitCancelHarness;
#[async_trait]
impl HarnessRunner for AwaitCancelHarness {
    async fn execute(
        &self,
        _: HarnessRequest,
        _: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        cancel.cancelled().await;
        Err(HarnessError::new(HarnessErrorKind::Cancelled)
            .with_observed_cost(Some(CostUsd::from_usd_whole(1))))
    }
}

fn test_worker(
    store: Arc<FlakyStore>,
    harness: Arc<dyn HarnessRunner>,
    max_claim_attempts: u32,
    now: DateTime<Utc>,
) -> Worker {
    let mut cfg = WorkerConfig::default_for(WorkerId::parse("w-test").unwrap());
    cfg.poll_interval = Duration::from_millis(10);
    cfg.drain_timeout = Duration::from_millis(50);
    cfg.claim_retry_policy = RetryPolicy {
        max_attempts: max_claim_attempts,
        initial_interval: Duration::from_millis(10),
        max_interval: Duration::from_millis(50),
        backoff_multiplier: 2.0,
    };
    Worker::new(
        cfg,
        store,
        Arc::new(StubArtifacts),
        harness,
        Arc::new(FixedClock(now)),
    )
}

#[tokio::test(start_paused = true)]
async fn worker_survives_transient_claim_errors_and_panicking_task_then_drains() {
    let now = Utc::now();
    let cancel = CancellationToken::new();
    let store = Arc::new(FlakyStore::new(
        vec![
            ClaimStep::TransientErr,
            ClaimStep::TransientErr,
            ClaimStep::Task {
                panic_on_complete: true,
            },
            ClaimStep::Task {
                panic_on_complete: false,
            },
            ClaimStep::CancelAndEmpty,
        ],
        cancel.clone(),
        now,
    ));
    let worker = test_worker(Arc::clone(&store), Arc::new(StubHarness), 3, now);

    worker.run_until_cancelled(cancel).await.unwrap();

    assert_eq!(store.claim_calls.load(Ordering::SeqCst), 5);
    assert_eq!(store.completed_count.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn worker_outlasts_sustained_claim_failures() {
    let now = Utc::now();
    let cancel = CancellationToken::new();
    let store = Arc::new(FlakyStore::new(
        std::iter::repeat_with(|| ClaimStep::TransientErr)
            .take(8)
            .collect(),
        cancel.clone(),
        now,
    ));
    let worker = test_worker(Arc::clone(&store), Arc::new(StubHarness), 3, now);

    worker.run_until_cancelled(cancel).await.unwrap();

    assert_eq!(store.claim_calls.load(Ordering::SeqCst), 9);
}

const TASK_YAML: &str = "version: \"1\"\nname: test\ndefault_max_output_bytes: 1048576\nstart_at: Work\nstates:\n  Work:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      workspace: read_only\n      network: disabled\n    next: Done\n  Done:\n    type: succeed\n";

#[tokio::test(start_paused = true)]
async fn shutdown_cancelled_task_is_requeued_not_failed() {
    let now = Utc::now();
    let cancel = CancellationToken::new();
    let mut inner = FlakyStore::new(
        vec![
            ClaimStep::Task {
                panic_on_complete: false,
            },
            ClaimStep::CancelAndEmpty,
        ],
        cancel.clone(),
        now,
    );
    inner.workflow_yaml = TASK_YAML.to_owned();
    inner.state_name = "Work".to_owned();
    let store = Arc::new(inner);
    let worker = test_worker(Arc::clone(&store), Arc::new(AwaitCancelHarness), 3, now);

    worker.run_until_cancelled(cancel).await.unwrap();

    assert_eq!(store.attempts_finished_cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(store.retries_scheduled.load(Ordering::SeqCst), 1);
    assert_eq!(*store.last_spend_micros.lock().unwrap(), 1_000_000);
    assert_eq!(store.tasks_failed.load(Ordering::SeqCst), 0);
}
