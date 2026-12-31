//! Main task-claiming worker loop and graceful shutdown drain.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use super::{Worker, dispatch, sweeper};
use crate::error::StoreError;
use crate::events::{ChangeEvent, next_wake, sleep_if_due};

/// Least time between claims while a ready task stays out of reach, because
/// another transaction holds its row.
const MIN_CLAIM_RETRY: Duration = Duration::from_millis(100);

impl Worker {
    /// Claims tasks as they become ready and runs them until `cancel` is
    /// triggered, then drains in-flight tasks.
    ///
    /// # Errors
    ///
    /// Returns `StoreError` when claiming a task fails with a non-retryable
    /// error, or when an in-flight task returns a
    /// store error while draining on shutdown.
    // Cohesive dispatch loop (sweep, claim, spawn, drain); splitting would obscure cancellation and permit ownership.
    #[expect(clippy::too_many_lines)]
    pub async fn run_until_cancelled(&self, cancel: CancellationToken) -> Result<(), StoreError> {
        let semaphore = Arc::new(Semaphore::new(self.deps.config.max_concurrent_tasks.get()));
        let mut join_set: JoinSet<Result<(), StoreError>> = JoinSet::new();
        // Maintenance sweeps run in their own task so they never starve
        // when every concurrency permit is held by long-running tasks.
        let sweep_cancel = cancel.child_token();
        let mut sweep_handle = tokio::spawn(sweeper::run(
            sweeper::Sweeper::new(&self.deps, self.events.as_ref()),
            sweep_cancel.clone(),
        ));
        // Subscribed before the first claim, so no ready task falls between.
        let mut changes = self.events.subscribe();
        let mut consecutive_claim_failures: u32 = 0;
        let mut fatal_err: Option<StoreError> = None;
        // Set when a `select!` arm consumed `sweep_handle`; the shutdown
        // drain below must not re-await a completed `JoinHandle`.
        let mut sweep_consumed = false;
        // In-flight tasks are cancelled only after the drain deadline,
        // never merely because the loop stopped claiming: that is not a
        // task failure.
        let task_cancel = CancellationToken::new();

        loop {
            // The sweeper only exits on its own cancellation, so finishing
            // before the loop's cancel fires means it panicked (or was
            // aborted): maintenance is silently dead, which is fatal.
            if !cancel.is_cancelled() && sweep_handle.is_finished() {
                error!("maintenance sweeper exited unexpectedly");
                fatal_err = Some(StoreError::Backend {
                    message: "maintenance sweeper exited unexpectedly: sweeper task finished before cancellation".to_owned(),
                    source: None,
                });
                break;
            }

            // Reap any completed tasks without blocking the loop; isolate panics/aborts per task.
            while let Some(joined) = join_set.try_join_next() {
                reap_joined(joined);
            }

            // Acquire a concurrency permit *before* claiming/spawning so queued tasks stay bounded.
            let permit = tokio::select! {
                () = cancel.cancelled() => break,
                sweep_res = &mut sweep_handle => {
                    sweep_consumed = true;
                    fatal_err = Some(sweeper_exit_fatal(sweep_res));
                    break;
                }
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
                    let retry = self.claim_retry_delay().await;
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        sweep_res = &mut sweep_handle => {
                            sweep_consumed = true;
                            fatal_err = Some(sweeper_exit_fatal(sweep_res));
                            break;
                        }
                        // A finished task frees no claim wakeup on its own
                        // (it may have panicked without publishing), so reap
                        // one here or the loop idles until the next event.
                        // `join_next` on an empty set resolves `None`, and
                        // the `Some(..)` pattern disables the branch then.
                        Some(joined) = join_set.join_next() => reap_joined(joined),
                        () = next_wake(Some(&mut changes), readies_task) => {}
                        () = sleep_if_due(retry) => {}
                    }
                }
                Err(err) => {
                    drop(permit);
                    metrics::counter!("factory_worker_claim_errors_total").increment(1);
                    if !err.is_transient() {
                        error!(error = %err, "claim_next_task failed fatally; stopping worker loop");
                        fatal_err = Some(err.into());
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
                        sweep_res = &mut sweep_handle => {
                            sweep_consumed = true;
                            fatal_err = Some(sweeper_exit_fatal(sweep_res));
                            break;
                        }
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
        // any in-flight maintenance transaction before aborting. Skipped
        // when a loop `select!` arm already consumed the handle.
        if !sweep_consumed {
            sweep_cancel.cancel();
            tokio::select! {
                res = &mut sweep_handle => {
                    if let Err(err) = res {
                        // A cancelled join is expected (the sweeper was aborted
                        // on shutdown); a panic is a bug and must not be silent.
                        if err.is_panic() {
                            error!(error = %err, "maintenance sweeper panicked");
                        }
                    }
                }
                () = tokio::time::sleep(Duration::from_secs(5)) => {
                    warn!("sweep drain deadline expired; aborting maintenance sweeper");
                    sweep_handle.abort();
                    drop(sweep_handle.await);
                }
            }
        }
        if let Some(err) = fatal_err.or(drain_err) {
            return Err(err);
        }
        Ok(())
    }

    /// After an empty claim, how long until one could succeed without a
    /// notification announcing it; `None` when only a notification can.
    async fn claim_retry_delay(&self) -> Option<Duration> {
        match self.deps.store.next_claim_due(self.deps.clock.now()).await {
            Ok(due) => due.map(|due| due.max(MIN_CLAIM_RETRY)),
            Err(err) => {
                warn!(error = %err, "next claim lookup failed");
                Some(self.deps.config.claim_retry_policy.max_interval)
            }
        }
    }
}

/// Reaps one finished task, isolating panics/aborts per task.
fn reap_joined(joined: Result<Result<(), StoreError>, tokio::task::JoinError>) {
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(err)) => error!(error = %err, "worker task returned store error"),
        Err(join_err) => record_task_join_error(&join_err),
    }
}

/// Builds the fatal error for a sweeper that ended on its own, plus the
/// log line naming how it ended.
fn sweeper_exit_fatal(result: Result<(), tokio::task::JoinError>) -> StoreError {
    let detail = match result {
        Ok(()) => "completed without cancellation".to_owned(),
        Err(err) if err.is_panic() => format!("panicked: {err}"),
        Err(err) => format!("aborted: {err}"),
    };
    error!(detail = %detail, "maintenance sweeper exited unexpectedly");
    StoreError::Backend {
        message: format!("maintenance sweeper exited unexpectedly: {detail}"),
        source: None,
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

/// Whether a change may have made a task claimable.
fn readies_task(event: &ChangeEvent) -> bool {
    matches!(event, ChangeEvent::TaskReady | ChangeEvent::Resync)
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
