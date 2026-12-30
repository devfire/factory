use crate::error::RunStoreError;
use crate::events::{ChangeEvent, EventBus, next_wake};
use crate::ids::TaskId;
use crate::model::ClaimedTask;
use crate::ports::RunWorkerStore;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Background lease renewal handle for an in-flight task execution.
///
/// If the store reports [`RunStoreError::StaleLease`], or lease renewal fails
/// transiently for longer than the lease TTL (so another worker may already
/// have reclaimed the task), the heartbeater cancels the task's execution
/// token and records that the lease was lost so the caller aborts committing.
/// Dropping the handle (e.g. on panic/abort) also stops the renewal loop.
#[must_use = "lease heartbeater must be stopped and joined after task execution"]
pub(super) struct LeaseHeartbeater {
    task_id: TaskId,
    stop: CancellationToken,
    lease_lost: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LeaseHeartbeater {
    pub(super) fn spawn(
        store: Arc<dyn RunWorkerStore>,
        claimed: &ClaimedTask,
        lease_ttl: Duration,
        exec_cancel: CancellationToken,
        events: &Arc<dyn EventBus>,
    ) -> Self {
        Self::spawn_inner(
            store,
            super::commit::claimed_fence(claimed),
            lease_ttl,
            exec_cancel,
            events,
        )
    }

    fn spawn_inner(
        store: Arc<dyn RunWorkerStore>,
        fence: crate::ports::LeaseFence,
        lease_ttl: Duration,
        exec_cancel: CancellationToken,
        events: &Arc<dyn EventBus>,
    ) -> Self {
        let task_id = fence.task_id;
        let run_id = fence.run_id;
        // Child of the execution token: cancelling execution (shutdown) stops
        // renewal too, so a dead task never keeps renewing its lease.
        let stop = exec_cancel.child_token();
        let lease_lost = Arc::new(AtomicBool::new(false));
        let interval = (lease_ttl / 3).max(Duration::from_millis(100));
        // A cancellation fences the lease and publishes `ChangeEvent::Run`;
        // listening for our own run renews at once instead of waiting up
        // to `lease_ttl / 3` for the next heartbeat.
        let mut changes = events.subscribe();

        let stop_loop = stop.clone();
        let lost_flag = Arc::clone(&lease_lost);
        let handle = tokio::spawn(async move {
            let mut last_renewed_at = Instant::now();
            loop {
                tokio::select! {
                    () = stop_loop.cancelled() => break,
                    () = next_wake(Some(&mut changes), |event| {
                        matches!(event, ChangeEvent::Run { run_id: id, .. } if *id == run_id)
                    }) => {}
                    () = tokio::time::sleep(interval) => {}
                }
                // Bound the renewal by the remaining TTL so a hung DB
                // cannot stall self-fencing, and race it against
                // stop_loop so shutdown is not delayed.
                let remaining = lease_ttl.saturating_sub(last_renewed_at.elapsed());
                let renew_timeout = remaining.max(Duration::from_millis(100));
                let renew_res = tokio::select! {
                    () = stop_loop.cancelled() => break,
                    res = tokio::time::timeout(
                        renew_timeout,
                        store.renew_lease(&fence, lease_ttl),
                    ) => res,
                };
                match renew_res {
                    Ok(Ok(())) => last_renewed_at = Instant::now(),
                    Ok(Err(RunStoreError::StaleLease { .. })) => {
                        lost_flag.store(true, Ordering::SeqCst);
                        exec_cancel.cancel();
                        break;
                    }
                    Ok(Err(err)) => {
                        if last_renewed_at.elapsed() >= lease_ttl {
                            lost_flag.store(true, Ordering::SeqCst);
                            exec_cancel.cancel();
                            break;
                        }
                        warn!(
                            task_id = %task_id,
                            error = %err,
                            "transient lease renewal error"
                        );
                    }
                    Err(_elapsed) => {
                        if last_renewed_at.elapsed() >= lease_ttl {
                            lost_flag.store(true, Ordering::SeqCst);
                            exec_cancel.cancel();
                            break;
                        }
                        warn!(task_id = %task_id, "lease renewal timed out");
                    }
                }
            }
        });

        Self {
            task_id,
            stop,
            lease_lost,
            handle: Some(handle),
        }
    }

    /// Reports whether the lease was lost, without stopping the renewal
    /// loop. Lets callers keep the heartbeater running across
    /// post-execution commit retries and check the flag before
    /// committing, instead of stopping the loop first.
    pub(super) fn is_lost(&self) -> bool {
        self.lease_lost.load(Ordering::SeqCst)
    }

    /// Stops the background renewal loop, awaits its completion, and reports whether the lease was lost.
    pub(super) async fn stop_and_check_lost(mut self) -> bool {
        self.stop.cancel();
        if let Some(handle) = self.handle.take()
            && let Err(err) = handle.await
        {
            warn!(task_id = %self.task_id, error = %err, "lease heartbeater join error");
        }
        self.lease_lost.load(Ordering::SeqCst)
    }
}

impl Drop for LeaseHeartbeater {
    /// Panic/abort path: the caller may never reach `stop_and_check_lost`, so
    /// the renewal loop must not outlive this handle.
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{LeaseEpoch, WorkerId};
    use crate::test_support::StubRunWorkerStore;
    use async_trait::async_trait;

    struct TransientStore;
    #[async_trait]
    impl StubRunWorkerStore for TransientStore {
        async fn renew_lease(
            &self,
            _: &crate::ports::LeaseFence,
            _: Duration,
        ) -> Result<(), RunStoreError> {
            Err(RunStoreError::Backend {
                message: "transient db blip".to_owned(),
                source: None,
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn self_fences_after_ttl_of_transient_errors() {
        let exec_cancel = CancellationToken::new();
        let heartbeater = LeaseHeartbeater::spawn_inner(
            Arc::new(TransientStore),
            crate::ports::LeaseFence {
                run_id: crate::ids::RunId::new(),
                task_id: TaskId::new(),
                lease_owner: WorkerId::parse("worker-1").unwrap(),
                lease_epoch: LeaseEpoch::from_i64(1),
            },
            Duration::from_millis(300),
            exec_cancel.clone(),
            &{
                let bus: Arc<dyn EventBus> = Arc::new(crate::events::BroadcastEventBus::default());
                bus
            },
        );
        tokio::time::timeout(Duration::from_secs(5), exec_cancel.cancelled())
            .await
            .unwrap();
        assert!(heartbeater.stop_and_check_lost().await);
    }

    struct StaleStore;
    #[async_trait]
    impl StubRunWorkerStore for StaleStore {
        async fn renew_lease(
            &self,
            _: &crate::ports::LeaseFence,
            _: Duration,
        ) -> Result<(), RunStoreError> {
            Err(RunStoreError::StaleLease {
                task_id: TaskId::new(),
                expected: LeaseEpoch::from_i64(1),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn run_change_renews_lease_immediately_not_after_heartbeat() {
        let bus = Arc::new(crate::events::BroadcastEventBus::default());
        let dyn_bus: Arc<dyn EventBus> = bus.clone();
        let run_id = crate::ids::RunId::new();
        let exec_cancel = CancellationToken::new();
        let heartbeater = LeaseHeartbeater::spawn_inner(
            Arc::new(StaleStore),
            crate::ports::LeaseFence {
                run_id,
                task_id: TaskId::new(),
                lease_owner: WorkerId::parse("worker-1").unwrap(),
                lease_epoch: LeaseEpoch::from_i64(1),
            },
            Duration::from_secs(60),
            exec_cancel.clone(),
            &dyn_bus,
        );
        // With a 60s TTL the heartbeat is 20s away; a `Run` change for
        // our own run must wake the renewal at once. Paused time would
        // auto-advance to the heartbeat in any case, so gate on real
        // promptness by publishing before yielding: the token must fire
        // without awaiting the 20s timer (the timeout still bounds it).
        bus.publish(ChangeEvent::Run {
            tenant_id: uuid::Uuid::from_u128(1),
            run_id,
            seq: 1,
        });
        tokio::time::timeout(Duration::from_secs(5), exec_cancel.cancelled())
            .await
            .unwrap();
        assert!(heartbeater.stop_and_check_lost().await);
    }
}
