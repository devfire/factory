mod dispatch;
mod lease;
mod llm_credentials;
mod outcome;
mod task_exec;

use crate::error::StoreError;
use crate::ids::WorkerId;
use crate::model::RetryPolicy;
use crate::ports::{ArtifactStore, Clock, HarnessRunner, RunStore, SweepReport};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
#[cfg(test)]
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

/// Configuration for a task worker replica.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub worker_id: WorkerId,
    pub max_concurrent_tasks: NonZeroUsize,
    pub poll_interval: Duration,
    pub sweep_interval: Duration,
    pub lease_ttl: Duration,
    pub step_timeout: Duration,
    pub retry_policy: RetryPolicy,
    pub claim_retry_policy: RetryPolicy,
    /// Graceful-shutdown drain deadline: in-flight tasks get this long to
    /// finish after the loop stops claiming, then their execution token
    /// is cancelled (shutdown-cancelled tasks are requeued, not failed).
    pub drain_timeout: Duration,
}

impl WorkerConfig {
    #[must_use]
    pub fn default_for(worker_id: WorkerId) -> Self {
        Self {
            worker_id,
            max_concurrent_tasks: NonZeroUsize::new(4).unwrap_or(NonZeroUsize::MIN),
            poll_interval: Duration::from_millis(500),
            sweep_interval: Duration::from_secs(5),
            lease_ttl: Duration::from_secs(60),
            step_timeout: Duration::from_secs(900),
            retry_policy: RetryPolicy::default(),
            claim_retry_policy: RetryPolicy {
                max_attempts: 5,
                initial_interval: Duration::from_millis(250),
                max_interval: Duration::from_secs(10),
                backoff_multiplier: 2.0,
            },
            drain_timeout: Duration::from_secs(30),
        }
    }
}

/// Shared worker dependencies cloned into spawned task executions.
#[derive(Clone)]
pub(super) struct WorkerDeps {
    pub(super) config: WorkerConfig,
    pub(super) store: Arc<dyn RunStore>,
    pub(super) artifacts: Arc<dyn ArtifactStore>,
    pub(super) harness: Arc<dyn HarnessRunner>,
    pub(super) clock: Arc<dyn Clock>,
    /// Tenant LLM execution deps (issue #52 Phase 2); `None` when the
    /// worker holds no decryption ring — stored-secret connections then
    /// resolve to nothing and tasks fail closed.
    pub(super) llm: Option<Arc<llm_credentials::LlmExecutionDeps>>,
}

/// Active-active task-claiming worker loop.
pub struct Worker {
    deps: WorkerDeps,
}

impl Worker {
    #[must_use]
    pub fn new(
        config: WorkerConfig,
        store: Arc<dyn RunStore>,
        artifacts: Arc<dyn ArtifactStore>,
        harness: Arc<dyn HarnessRunner>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            deps: WorkerDeps {
                config,
                store,
                artifacts,
                harness,
                clock,
                llm: None,
            },
        }
    }

    /// Enables tenant LLM credential resolution at task start (issue #52
    /// Phase 2): bound rows are loaded and decrypted per task (no cache).
    #[must_use]
    pub fn with_llm_execution(
        mut self,
        store: Arc<dyn crate::llm_provider::LlmProviderStore>,
        ring: Option<Arc<crate::llm_crypto::SecretDecryptionRing>>,
        federated: Option<Arc<dyn crate::llm_provider::CredentialSource>>,
    ) -> Self {
        self.deps.llm = Some(Arc::new(llm_credentials::LlmExecutionDeps::new(
            store, ring, federated,
        )));
        self
    }

    /// Runs the polling & execution loop until `cancel` is triggered, then drains in-flight tasks.
    ///
    /// # Errors
    ///
    /// Returns `StoreError` when claiming a task fails fatally (non-retryable
    /// error or exhausted claim retries), or when an in-flight task returns a
    /// store error while draining on shutdown.
    // Cohesive polling loop (sweep, claim, spawn, drain); splitting would obscure cancellation and permit ownership.
    #[allow(clippy::too_many_lines)]
    pub async fn run_until_cancelled(&self, cancel: CancellationToken) -> Result<(), StoreError> {
        let semaphore = Arc::new(Semaphore::new(self.deps.config.max_concurrent_tasks.get()));
        let mut join_set: JoinSet<Result<(), StoreError>> = JoinSet::new();
        // Maintenance sweeps run on an independent timer so they never starve
        // when every concurrency permit is held by long-running tasks.
        let sweep_interval = self
            .deps
            .config
            .sweep_interval
            .max(Duration::from_millis(10));
        let sweep_store = Arc::clone(&self.deps.store);
        let sweep_clock = Arc::clone(&self.deps.clock);
        let sweep_cancel = cancel.clone();
        let sweep_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sweep_interval);
            loop {
                tokio::select! {
                    biased;
                    () = sweep_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = sweep_store.sweep_maintenance(sweep_clock.now(), 50).await {
                            warn!(error = %err, "maintenance sweep failed");
                        }
                    }
                }
            }
        });
        let mut consecutive_claim_failures: u32 = 0;
        let mut fatal_err: Option<StoreError> = None;
        // In-flight tasks are cancelled only after the drain deadline
        // (or immediately on a fatal claim failure), never merely because
        // the loop stopped claiming: shutdown is not a task failure.
        let task_cancel = CancellationToken::new();

        loop {
            // Reap any completed tasks without blocking the loop; isolate panics/aborts per task.
            while let Some(joined) = join_set.try_join_next() {
                match joined {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => error!(error = %err, "worker task returned store error"),
                    Err(join_err) => record_task_join_error(&join_err),
                }
            }

            // Acquire a concurrency permit *before* claiming/spawning so queued tasks stay bounded.
            let permit = tokio::select! {
                () = cancel.cancelled() => break,
                res = Arc::clone(&semaphore).acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };

            let now = self.deps.clock.now();
            let claim = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = self
                    .deps
                    .store
                    .claim_next_task(
                        &self.deps.config.worker_id,
                        self.deps.config.lease_ttl,
                        now,
                    ) => res,
            };
            match claim {
                Ok(Some(claimed)) => {
                    consecutive_claim_failures = 0;
                    let deps = self.deps.clone();
                    let task_token = task_cancel.child_token();

                    join_set.spawn(async move {
                        let _permit = permit;
                        dispatch::execute_claimed_task(&deps, claimed, task_token).await
                    });
                }
                Ok(None) => {
                    consecutive_claim_failures = 0;
                    drop(permit);
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(self.deps.config.poll_interval) => {}
                    }
                }
                Err(err) => {
                    drop(permit);
                    metrics::counter!("factory_worker_claim_errors_total").increment(1);
                    let max_attempts = self.deps.config.claim_retry_policy.max_attempts.max(1);
                    consecutive_claim_failures = consecutive_claim_failures.saturating_add(1);
                    if !is_retryable_claim_error(&err) || consecutive_claim_failures >= max_attempts
                    {
                        error!(
                            error = %err,
                            consecutive_failures = consecutive_claim_failures,
                            max_attempts,
                            "claim_next_task failed fatally; stopping worker loop"
                        );
                        fatal_err = Some(err);
                        break;
                    }
                    let delay = self
                        .deps
                        .config
                        .claim_retry_policy
                        .next_delay(consecutive_claim_failures);
                    warn!(
                        error = %err,
                        consecutive_failures = consecutive_claim_failures,
                        max_attempts,
                        backoff_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "claim_next_task failed; backing off before retry"
                    );
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }

        // Drain in-flight tasks: they keep running (their token is not
        // the loop cancel token) for up to `drain_timeout`, then are
        // cancelled. A fatal claim failure cancels them immediately.
        if fatal_err.is_some() {
            task_cancel.cancel();
        }
        let mut drain_err: Option<StoreError> = None;
        if tokio::time::timeout(
            self.deps.config.drain_timeout,
            drain_join_set(&mut join_set, &mut drain_err),
        )
        .await
        .is_err()
        {
            warn!(
                drain_timeout_ms =
                    u64::try_from(self.deps.config.drain_timeout.as_millis()).unwrap_or(u64::MAX),
                "worker drain deadline expired; cancelling in-flight tasks"
            );
            task_cancel.cancel();
            drain_join_set(&mut join_set, &mut drain_err).await;
        }
        sweep_handle.abort();
        if sweep_handle.await.is_err() {
            // Expected: the sweeper was aborted (cancelled) on shutdown.
        }
        if let Some(err) = fatal_err.or(drain_err) {
            return Err(err);
        }
        Ok(())
    }

    /// Runs a single lock-free maintenance sweep (reclaim expired leases, promote retries, expire approvals/runs).
    ///
    /// # Errors
    ///
    /// Propagates `StoreError` from the store's maintenance sweep.
    pub async fn sweep_once(&self) -> Result<SweepReport, StoreError> {
        self.deps
            .store
            .sweep_maintenance(self.deps.clock.now(), 50)
            .await
    }

    /// Claims and executes at most one ready task (useful in tests and single-shot CLI runs).
    ///
    /// # Errors
    ///
    /// Propagates `StoreError` when claiming the next task or executing the
    /// claimed task fails.
    pub async fn step_once(&self, cancel: CancellationToken) -> Result<bool, StoreError> {
        let now = self.deps.clock.now();
        let Some(claimed) = self
            .deps
            .store
            .claim_next_task(&self.deps.config.worker_id, self.deps.config.lease_ttl, now)
            .await?
        else {
            return Ok(false);
        };

        dispatch::execute_claimed_task(&self.deps, claimed, cancel).await?;
        Ok(true)
    }
}

fn is_retryable_claim_error(err: &StoreError) -> bool {
    match err {
        StoreError::Backend { .. } => true,
        StoreError::RunNotFound(_)
        | StoreError::TaskNotFound(_)
        | StoreError::ApprovalNotFound(_)
        | StoreError::ArtifactNotFound(_)
        | StoreError::WorkflowNotFound(_)
        | StoreError::WorkflowRevisionNotFound { .. }
        | StoreError::WorkflowNameConflict { .. }
        | StoreError::WorkflowRevisionConflict { .. }
        | StoreError::WorkflowArchived(_)
        | StoreError::WorkflowNameMismatch { .. }
        | StoreError::StaleLease { .. }
        | StoreError::IdempotencyConflict { .. }
        | StoreError::IdempotencyInProgress { .. }
        | StoreError::InvalidTransition { .. }
        | StoreError::BudgetExceeded { .. }
        | StoreError::Domain(_)
        | StoreError::Forbidden { .. }
        | StoreError::LlmProviderNotFound(_)
        | StoreError::LlmProviderConflict { .. }
        | StoreError::Decode { .. } => false,
    }
}

fn record_task_join_error(join_err: &tokio::task::JoinError) {
    let outcome = if join_err.is_panic() {
        "panicked"
    } else {
        "aborted"
    };
    metrics::counter!("factory_worker_tasks_total", "outcome" => outcome).increment(1);
    error!(error = %join_err, outcome, "isolated worker task join error");
}

/// Joins every in-flight task, isolating panics/aborts per task and keeping
/// the first store error encountered.
async fn drain_join_set(
    join_set: &mut JoinSet<Result<(), StoreError>>,
    drain_err: &mut Option<StoreError>,
) {
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                error!(error = %err, "worker task returned store error during drain");
                if drain_err.is_none() {
                    *drain_err = Some(err);
                }
            }
            Err(join_err) => record_task_join_error(&join_err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HarnessError;
    use crate::ids::{
        ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch,
        RelativeArtifactPath, RevisionId, RunId, Sha256Hex, StateName, TaskId,
    };
    use crate::model::{
        ApprovalDecision, ApprovalRequest, Artifact, ArtifactSummary, AttemptErrorKind,
        AttemptStatus, ClaimedTask, CostUsd, CreateRunRequest, HarnessRequest, IdempotencyPolicy,
        IdempotentOutcome, RunEvent, RunLimits, RunStatus, TaskAttempt, TaskOutcome, TaskStatus,
        WorkflowRun, WorkflowTask, WorkspaceRevision,
    };
    use crate::ports::{CompleteTaskTransition, FailTaskTransition, ScheduleRetryTransition};
    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SUCCEED_YAML: &str =
        "version: \"1\"\nname: test\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

    struct FixedClock(DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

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
        last_retry_cost_micros: Mutex<i64>,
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
                last_retry_cost_micros: Mutex::new(0),
                workflow_yaml: SUCCEED_YAML.to_owned(),
                state_name: "Done".to_owned(),
                cancel,
                now,
            }
        }

        fn make_claimed(&self, worker_id: &WorkerId, panic_on_complete: bool) -> ClaimedTask {
            let run_id = RunId::new();
            let task_id = TaskId::new();
            if panic_on_complete {
                self.panic_task_ids.lock().unwrap().push(task_id);
            }
            let run = WorkflowRun {
                id: run_id,
                tenant_id: uuid::Uuid::nil(),
                workflow_id: None,
                workflow_revision: None,
                workflow_name: "test".to_owned(),
                workflow_yaml: self.workflow_yaml.clone(),
                workflow_sha256: Sha256Hex::digest_bytes(SUCCEED_YAML.as_bytes()),
                repo_url: "https://example.invalid/repo.git".to_owned(),
                base_commit_sha: "deadbeef".to_owned(),
                prompt: "noop".to_owned(),
                verify_command: Vec::new(),
                status: RunStatus::Running,
                limits: RunLimits::default(),
                transitions_count: 0,
                active_seconds: 0,
                cost_usd: CostUsd::ZERO,
                created_at: self.now,
                updated_at: self.now,
                wall_clock_deadline_at: self.now + chrono::Duration::hours(1),
            };
            let task = WorkflowTask {
                id: task_id,
                run_id,
                state_name: StateName::parse(&self.state_name).unwrap(),
                visit_index: 1,
                status: TaskStatus::Running,
                idempotency_policy: IdempotencyPolicy::SafeToRepeat,
                input_revision_id: None,
                output_revision_id: None,
                input_json: serde_json::json!({}),
                output_json: None,
                lease_owner: Some(worker_id.clone()),
                lease_epoch: LeaseEpoch::from_i64(1),
                lease_expires_at: Some(self.now + chrono::Duration::seconds(60)),
                next_run_at: None,
                created_at: self.now,
                updated_at: self.now,
            };
            ClaimedTask {
                tenant_id: uuid::Uuid::nil(),
                run,
                task,
                input_revision: None,
                lease_owner: worker_id.clone(),
                lease_epoch: LeaseEpoch::from_i64(1),
            }
        }
    }

    #[async_trait]
    impl RunStore for FlakyStore {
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
                .contains(&transition.task_id);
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

        async fn create_run_idempotent(
            &self,
            _: &crate::identity::AuthContext,
            _: &IdempotencyKey,
            _: &CreateRunRequest,
            _: DateTime<Utc>,
        ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
            unimplemented!()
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
        async fn record_attempt_finished(
            &self,
            _: AttemptId,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            status: AttemptStatus,
            _: Option<i32>,
            _: Option<CostUsd>,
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
            transition: ScheduleRetryTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            self.retries_scheduled.fetch_add(1, Ordering::SeqCst);
            *self.last_retry_cost_micros.lock().unwrap() = transition.cost_delta_usd.as_micros();
            Ok(())
        }
        async fn decide_approval_idempotent(
            &self,
            _: &crate::identity::AuthContext,
            _: &IdempotencyKey,
            _: RunId,
            _: &ApprovalDecision,
            _: DateTime<Utc>,
        ) -> Result<ApprovalRequest, StoreError> {
            unimplemented!()
        }
        async fn get_run(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<WorkflowRun, StoreError> {
            unimplemented!()
        }
        async fn list_runs(
            &self,
            _: &crate::identity::AuthContext,
            _: u32,
        ) -> Result<Vec<WorkflowRun>, StoreError> {
            unimplemented!()
        }
        async fn list_tasks(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Vec<WorkflowTask>, StoreError> {
            unimplemented!()
        }
        async fn get_latest_approval(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Option<ApprovalRequest>, StoreError> {
            unimplemented!()
        }
        async fn list_events(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
            _: i64,
            _: u32,
        ) -> Result<Vec<RunEvent>, StoreError> {
            unimplemented!()
        }
        async fn get_revision(
            &self,
            _: &crate::identity::AuthContext,
            _: RevisionId,
        ) -> Result<WorkspaceRevision, StoreError> {
            unimplemented!()
        }
    }

    struct StubArtifacts;
    #[async_trait]
    impl ArtifactStore for StubArtifacts {
        async fn put_artifact(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
            _: TaskId,
            _: RelativeArtifactPath,
            _: &str,
            _: Vec<u8>,
            _: DateTime<Utc>,
        ) -> Result<Artifact, StoreError> {
            unimplemented!()
        }
        async fn get_artifact(
            &self,
            _: &crate::identity::AuthContext,
            _: ArtifactId,
        ) -> Result<Artifact, StoreError> {
            unimplemented!()
        }
        async fn list_artifacts(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Vec<Artifact>, StoreError> {
            unimplemented!()
        }
        async fn list_artifact_summaries(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Vec<ArtifactSummary>, StoreError> {
            unimplemented!()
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
            Err(HarnessError::Cancelled {
                cost_usd: Some(CostUsd::from_usd_whole(1)),
            })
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
    async fn worker_exits_after_sustained_claim_failures() {
        let now = Utc::now();
        let cancel = CancellationToken::new();
        let store = Arc::new(FlakyStore::new(
            vec![
                ClaimStep::TransientErr,
                ClaimStep::TransientErr,
                ClaimStep::TransientErr,
            ],
            cancel.clone(),
            now,
        ));
        let worker = test_worker(Arc::clone(&store), Arc::new(StubHarness), 3, now);

        let err = worker.run_until_cancelled(cancel).await.unwrap_err();
        assert!(matches!(err, StoreError::Backend { .. }));
        assert_eq!(store.claim_calls.load(Ordering::SeqCst), 3);
    }

    const TASK_YAML: &str = "version: \"1\"\nname: test\nstart_at: Work\nstates:\n  Work:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      workspace: read_only\n      network: disabled\n    next: Done\n  Done:\n    type: succeed\n";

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
        assert_eq!(*store.last_retry_cost_micros.lock().unwrap(), 1_000_000);
        assert_eq!(store.tasks_failed.load(Ordering::SeqCst), 0);
    }
}
