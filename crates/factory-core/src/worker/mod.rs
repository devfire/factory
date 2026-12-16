mod dispatch;
mod lease;
mod outcome;
mod task_exec;

#[cfg(test)]
mod tests;

use crate::error::StoreError;
use crate::ids::WorkerId;
use crate::model::RetryPolicy;
use crate::ports::{ArtifactStore, Clock, HarnessRunner, RunStore, SweepReport};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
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
    pub approval_timeout: Duration,
    pub retry_policy: RetryPolicy,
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
            approval_timeout: Duration::from_secs(86_400),
            retry_policy: RetryPolicy::default(),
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
            },
        }
    }

    /// Runs the polling & execution loop until `cancel` is triggered, then drains in-flight tasks.
    pub async fn run_until_cancelled(&self, cancel: CancellationToken) -> Result<(), StoreError> {
        let semaphore = Arc::new(Semaphore::new(self.deps.config.max_concurrent_tasks.get()));
        let mut join_set: JoinSet<Result<(), StoreError>> = JoinSet::new();
        let mut last_sweep: Option<Instant> = None;

        loop {
            // Reap any completed tasks without blocking the loop.
            while let Some(joined) = join_set.try_join_next() {
                handle_join_result(joined)?;
            }

            if last_sweep.is_none_or(|prev| prev.elapsed() >= self.deps.config.sweep_interval) {
                if let Err(err) = self.sweep_once().await {
                    warn!(error = %err, "maintenance sweep failed");
                }
                last_sweep = Some(Instant::now());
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
            match self
                .deps
                .store
                .claim_next_task(
                    &self.deps.config.worker_id,
                    self.deps.config.lease_ttl,
                    now,
                )
                .await?
            {
                Some(claimed) => {
                    let deps = self.deps.clone();
                    let task_cancel = cancel.child_token();

                    join_set.spawn(async move {
                        let _permit = permit;
                        dispatch::execute_claimed_task(&deps, claimed, task_cancel).await
                    });
                }
                None => {
                    drop(permit);
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(self.deps.config.poll_interval) => {}
                    }
                }
            }
        }

        // Drain all in-flight tasks cleanly; propagate panics via JoinError.
        while let Some(joined) = join_set.join_next().await {
            handle_join_result(joined)?;
        }
        Ok(())
    }

    /// Runs a single lock-free maintenance sweep (reclaim expired leases, promote retries, expire approvals/runs).
    pub async fn sweep_once(&self) -> Result<SweepReport, StoreError> {
        self.deps
            .store
            .sweep_maintenance(self.deps.clock.now(), 50)
            .await
    }

    /// Claims and executes at most one ready task (useful in tests and single-shot CLI runs).
    pub async fn step_once(&self, cancel: CancellationToken) -> Result<bool, StoreError> {
        let now = self.deps.clock.now();
        let Some(claimed) = self
            .deps
            .store
            .claim_next_task(
                &self.deps.config.worker_id,
                self.deps.config.lease_ttl,
                now,
            )
            .await?
        else {
            return Ok(false);
        };

        dispatch::execute_claimed_task(&self.deps, claimed, cancel).await?;
        Ok(true)
    }
}

fn handle_join_result(
    joined: Result<Result<(), StoreError>, tokio::task::JoinError>,
) -> Result<(), StoreError> {
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            error!(error = %err, "worker task returned store error");
            Ok(())
        }
        Err(join_err) => Err(StoreError::Backend {
            message: format!("worker task panicked or was aborted: {join_err}"),
            source: Some(Box::new(join_err)),
        }),
    }
}
