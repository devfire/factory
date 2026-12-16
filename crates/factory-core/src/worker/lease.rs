use crate::error::StoreError;
use crate::ids::TaskId;
use crate::model::ClaimedTask;
use crate::ports::{Clock, RunStore};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Background lease renewal handle for an in-flight task execution.
///
/// If the store reports [`StoreError::StaleLease`], the heartbeater cancels the task's
/// execution token and records that the lease was lost so the caller aborts committing.
#[must_use = "lease heartbeater must be stopped and joined after task execution"]
pub(super) struct LeaseHeartbeater {
    task_id: TaskId,
    stop: CancellationToken,
    lease_lost: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl LeaseHeartbeater {
    pub(super) fn spawn(
        store: Arc<dyn RunStore>,
        clock: Arc<dyn Clock>,
        claimed: &ClaimedTask,
        lease_ttl: Duration,
        exec_cancel: CancellationToken,
    ) -> Self {
        let task_id = claimed.task.id;
        let owner = claimed.lease_owner.clone();
        let epoch = claimed.lease_epoch;
        let stop = CancellationToken::new();
        let lease_lost = Arc::new(AtomicBool::new(false));
        let interval = (lease_ttl / 3).max(Duration::from_millis(100));

        let stop_loop = stop.clone();
        let lost_flag = Arc::clone(&lease_lost);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop_loop.cancelled() => break,
                    () = tokio::time::sleep(interval) => {
                        match store
                            .renew_lease(task_id, &owner, epoch, lease_ttl, clock.now())
                            .await
                        {
                            Ok(()) => {}
                            Err(StoreError::StaleLease { .. }) => {
                                lost_flag.store(true, Ordering::SeqCst);
                                exec_cancel.cancel();
                                break;
                            }
                            Err(err) => {
                                warn!(
                                    task_id = %task_id,
                                    error = %err,
                                    "transient lease renewal error"
                                );
                            }
                        }
                    }
                }
            }
        });

        Self {
            task_id,
            stop,
            lease_lost,
            handle,
        }
    }

    /// Stops the background renewal loop, awaits its completion, and reports whether the lease was lost.
    pub(super) async fn stop_and_check_lost(self) -> bool {
        self.stop.cancel();
        if let Err(err) = self.handle.await {
            warn!(task_id = %self.task_id, error = %err, "lease heartbeater join error");
        }
        self.lease_lost.load(Ordering::SeqCst)
    }
}
