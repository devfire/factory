mod commit;
mod dispatch;
mod failure_report;
mod lease;
mod llm_credentials;
#[cfg(test)]
mod loop_tests;
mod mcp_credentials;
mod outcome;
mod output;
mod task_exec;
#[cfg(test)]
mod verify_fix_loop_tests;

pub use failure_report::MAX_FAILURE_EXCERPT_BYTES;
pub use output::{MAX_INLINE_STDOUT_BYTES, MAX_INLINE_STRUCTURED_OUTPUT_BYTES};

use crate::error::StoreError;
use crate::ids::WorkerId;
use crate::model::RetryPolicy;
use crate::ports::{
    ArtifactStore, Clock, HarnessRunner, RunQueryStore, RunWorkerStore, SweepReport,
};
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
    /// Backoff between failed claims. `max_attempts` is ignored: transient
    /// claim errors are retried for as long as the worker runs.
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
    pub(super) store: Arc<dyn RunWorkerStore>,
    /// Read side of the same store, for the approval-binding check.
    pub(super) queries: Arc<dyn RunQueryStore>,
    pub(super) artifacts: Arc<dyn ArtifactStore>,
    pub(super) harness: Arc<dyn HarnessRunner>,
    pub(super) clock: Arc<dyn Clock>,
    /// Tenant LLM execution deps (issue #52 Phase 2); `None` when the
    /// worker holds no decryption ring — stored-secret connections then
    /// resolve to nothing and tasks fail closed.
    pub(super) llm: Option<Arc<llm_credentials::LlmExecutionDeps>>,
    pub(super) mcp: Option<Arc<mcp_credentials::McpExecutionDeps>>,
    /// Tenant skill store for resolving run skill snapshots at task
    /// start; `None` fails closed for tasks that request skills and
    /// mounts nothing for tasks that omit them.
    pub(super) skills: Option<Arc<dyn crate::ports::SkillStore>>,
    /// Resolves the forge grant of a run's repository; `None` fails such
    /// runs closed.
    pub(super) repositories: Option<Arc<dyn crate::repository::RepositoryStore>>,
}

/// Active-active task-claiming worker loop.
pub struct Worker {
    deps: WorkerDeps,
}

impl Worker {
    #[must_use]
    pub fn new<S: RunWorkerStore + RunQueryStore>(
        config: WorkerConfig,
        store: Arc<S>,
        artifacts: Arc<dyn ArtifactStore>,
        harness: Arc<dyn HarnessRunner>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            deps: WorkerDeps {
                config,
                queries: store.clone(),
                store,
                artifacts,
                harness,
                clock,
                llm: None,
                mcp: None,
                skills: None,
                repositories: None,
            },
        }
    }

    /// Enables task-start MCP resolution/refresh (issue #106).
    #[must_use]
    pub fn with_mcp_execution(
        mut self,
        store: Arc<dyn crate::mcp::McpExecutionStore>,
        ring: Option<Arc<crate::llm_crypto::SecretDecryptionRing>>,
        refresher: Option<Arc<dyn crate::mcp_oauth::McpTokenRefresher>>,
        operator_clients: Arc<crate::mcp_oauth::OperatorOAuthClientRegistry>,
    ) -> Self {
        self.deps.mcp = Some(Arc::new(mcp_credentials::McpExecutionDeps::new(
            store,
            ring,
            refresher,
            operator_clients,
        )));
        self
    }

    /// Enables tenant skill resolution at task start from the run's
    /// creation-time snapshot.
    #[must_use]
    pub fn with_skill_store(mut self, skills: Arc<dyn crate::ports::SkillStore>) -> Self {
        self.deps.skills = Some(skills);
        self
    }

    /// Enables runs on connected repositories (issue #145).
    #[must_use]
    pub fn with_repository_store(
        mut self,
        repositories: Arc<dyn crate::repository::RepositoryStore>,
    ) -> Self {
        self.deps.repositories = Some(repositories);
        self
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
    /// Returns `StoreError` when claiming a task fails with a non-retryable
    /// error, or when an in-flight task returns a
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
        let sweep_cancel = cancel.child_token();
        let sweep_cancel_loop = sweep_cancel.clone();
        // Exposed from the start, so the first failure shows as an increase.
        let sweep_failures = metrics::counter!("factory_worker_sweep_failures_total");
        sweep_failures.increment(0);
        let mut sweep_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sweep_interval);
            loop {
                tokio::select! {
                    biased;
                    () = sweep_cancel_loop.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = sweep_store.sweep_maintenance(sweep_clock.now(), 50).await {
                            sweep_failures.increment(1);
                            warn!(error = %err, "maintenance sweep failed");
                        }
                    }
                }
            }
        });
        let mut consecutive_claim_failures: u32 = 0;
        let mut fatal_err: Option<StoreError> = None;
        // In-flight tasks are cancelled only after the drain deadline,
        // never merely because the loop stopped claiming: that is not a
        // task failure.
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

            // `claim_next_task` commits a durable lease transition; racing
            // it against cancellation would drop the future mid-commit and
            // leak the claimed task until TTL expiry. Check cancellation
            // before claiming, then await the claim to completion: a task
            // claimed while shutdown raced in is still spawned (under
            // `task_cancel`, never the loop token) and drained below.
            if cancel.is_cancelled() {
                drop(permit);
                break;
            }
            let now = self.deps.clock.now();
            let claim = self
                .deps
                .store
                .claim_next_task(&self.deps.config.worker_id, self.deps.config.lease_ttl, now)
                .await;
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
                    if !is_retryable_claim_error(&err) {
                        error!(error = %err, "claim_next_task failed fatally; stopping worker loop");
                        fatal_err = Some(err);
                        break;
                    }
                    // Transient failures never stop the worker: an outage
                    // outlasting a retry budget would take every replica down.
                    consecutive_claim_failures = consecutive_claim_failures.saturating_add(1);
                    let delay = self
                        .deps
                        .config
                        .claim_retry_policy
                        .next_delay(consecutive_claim_failures);
                    warn!(
                        error = %err,
                        consecutive_failures = consecutive_claim_failures,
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
        // cancelled. This holds after a fatal claim failure too: lease
        // fencing, not cancellation, protects their transitions.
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
            // Bounded post-cancel drain: tasks that do not unwind shortly
            // after cancellation are aborted (last resort) rather than
            // hanging shutdown until SIGKILL.
            if tokio::time::timeout(
                Duration::from_secs(5),
                drain_join_set(&mut join_set, &mut drain_err),
            )
            .await
            .is_err()
            {
                warn!("post-cancel drain deadline expired; aborting in-flight tasks");
                join_set.abort_all();
                let mut abort_err: Option<StoreError> = None;
                drop(
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        drain_join_set(&mut join_set, &mut abort_err),
                    )
                    .await,
                );
                if drain_err.is_none() {
                    drain_err = abort_err;
                }
            }
        }
        // Signal the sweeper to stop and give it a bounded window to finish
        // any in-flight maintenance transaction before aborting.
        sweep_cancel.cancel();
        tokio::select! {
            res = &mut sweep_handle => {
                if res.is_err() {
                    // Expected: the sweeper was aborted (cancelled) on shutdown.
                }
            }
            () = tokio::time::sleep(Duration::from_secs(5)) => {
                warn!("sweep drain deadline expired; aborting maintenance sweeper");
                sweep_handle.abort();
                drop(sweep_handle.await);
            }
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
        | StoreError::InvalidData { .. }
        | StoreError::BudgetExceeded { .. }
        | StoreError::Domain(_)
        | StoreError::Forbidden { .. }
        | StoreError::LlmProviderNotFound(_)
        | StoreError::LlmProviderConflict { .. }
        | StoreError::SkillNotFound(_)
        | StoreError::SkillNameConflict { .. }
        | StoreError::InvalidSkill { .. }
        | StoreError::McpServerNotFound(_)
        | StoreError::McpServerNameConflict { .. }
        | StoreError::InvalidMcpServer { .. }
        | StoreError::McpServerNotConnected(_)
        | StoreError::McpServerConfigChanged(_)
        | StoreError::McpServerNotBound(_)
        | StoreError::McpToolOutsideBindingCeiling { .. }
        | StoreError::TenantNotFound(_)
        | StoreError::RepositoryNotFound(_)
        | StoreError::ForgeConnectionNotFound(_)
        | StoreError::RepositoryConflict { .. }
        | StoreError::InvalidRepositoryRequest { .. }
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
