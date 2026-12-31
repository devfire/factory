mod commit;
mod dispatch;
mod failure_report;
mod lease;
mod live_output;
mod llm_credentials;
#[cfg(test)]
mod loop_tests;
mod mcp_credentials;
mod outcome;
mod output;
mod runner;
mod sweeper;
mod task_exec;
mod trace_writer;
#[cfg(test)]
mod verify_fix_loop_tests;

pub use failure_report::MAX_FAILURE_EXCERPT_BYTES;
pub use output::{MAX_INLINE_STDOUT_BYTES, MAX_INLINE_STRUCTURED_OUTPUT_BYTES};

use crate::error::StoreError;
use crate::events::EventBus;
use crate::ids::WorkerId;
use crate::model::RetryPolicy;
use crate::ports::{
    ArtifactStore, Clock, HarnessRunner, RunQueryStore, RunWorkerStore, SweepReport,
};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
#[cfg(test)]
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Configuration for a task worker replica.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub worker_id: WorkerId,
    pub max_concurrent_tasks: NonZeroUsize,
    /// Pause before retrying after a failed maintenance sweep or lookup.
    pub sweep_retry_interval: Duration,
    pub lease_ttl: Duration,
    pub step_timeout: Duration,
    pub retry_policy: RetryPolicy,
    /// Backoff between failed claims. `max_attempts` is ignored: transient
    /// claim errors are retried for as long as the worker runs.
    pub claim_retry_policy: RetryPolicy,
    /// Backoff for retrying post-execution store commits (spend, attempt
    /// close, fenced transitions) on transient errors. The harness has
    /// already run by then, so these calls are retried rather than left to
    /// lease expiry, which would re-execute the task or mark it
    /// `OutcomeUnknown`. Kept short enough to fit inside the lease TTL.
    pub commit_retry_policy: RetryPolicy,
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
            sweep_retry_interval: Duration::from_secs(5),
            lease_ttl: Duration::from_secs(60),
            step_timeout: Duration::from_mins(15),
            retry_policy: RetryPolicy::default(),
            claim_retry_policy: RetryPolicy {
                max_attempts: 5,
                initial_interval: Duration::from_millis(250),
                max_interval: Duration::from_secs(10),
                backoff_multiplier: 2.0,
            },
            commit_retry_policy: RetryPolicy {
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
    /// Change notifications: the lease heartbeater subscribes so a
    /// cancellation of its own run renews the lease at once instead of
    /// waiting for the next heartbeat.
    pub(super) events: Arc<dyn EventBus>,
}

/// Active-active task-claiming worker loop.
pub struct Worker {
    deps: WorkerDeps,
    /// Wakes claiming and sweeping.
    events: Arc<dyn EventBus>,
}

impl Worker {
    #[must_use]
    pub fn new<S: RunWorkerStore + RunQueryStore>(
        config: WorkerConfig,
        store: Arc<S>,
        artifacts: Arc<dyn ArtifactStore>,
        harness: Arc<dyn HarnessRunner>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventBus>,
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
                events: events.clone(),
            },
            events,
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
            .map_err(Into::into)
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
