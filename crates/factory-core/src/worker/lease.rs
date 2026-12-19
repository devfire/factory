use crate::error::StoreError;
use crate::ids::{LeaseEpoch, TaskId, WorkerId};
use crate::model::ClaimedTask;
use crate::ports::{Clock, RunStore};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Background lease renewal handle for an in-flight task execution.
///
/// If the store reports [`StoreError::StaleLease`], or lease renewal fails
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
        store: Arc<dyn RunStore>,
        clock: Arc<dyn Clock>,
        claimed: &ClaimedTask,
        lease_ttl: Duration,
        exec_cancel: CancellationToken,
    ) -> Self {
        Self::spawn_inner(
            store,
            clock,
            claimed.task.id,
            claimed.lease_owner.clone(),
            claimed.lease_epoch,
            lease_ttl,
            exec_cancel,
        )
    }

    fn spawn_inner(
        store: Arc<dyn RunStore>,
        clock: Arc<dyn Clock>,
        task_id: TaskId,
        owner: WorkerId,
        epoch: LeaseEpoch,
        lease_ttl: Duration,
        exec_cancel: CancellationToken,
    ) -> Self {
        // Child of the execution token: cancelling execution (shutdown) stops
        // renewal too, so a dead task never keeps renewing its lease.
        let stop = exec_cancel.child_token();
        let lease_lost = Arc::new(AtomicBool::new(false));
        let interval = (lease_ttl / 3).max(Duration::from_millis(100));

        let stop_loop = stop.clone();
        let lost_flag = Arc::clone(&lease_lost);
        let handle = tokio::spawn(async move {
            let mut last_renewed_at = Instant::now();
            loop {
                tokio::select! {
                    () = stop_loop.cancelled() => break,
                    () = tokio::time::sleep(interval) => {
                        match store
                            .renew_lease(task_id, &owner, epoch, lease_ttl, clock.now())
                            .await
                        {
                            Ok(()) => last_renewed_at = Instant::now(),
                            Err(StoreError::StaleLease { .. }) => {
                                lost_flag.store(true, Ordering::SeqCst);
                                exec_cancel.cancel();
                                break;
                            }
                            Err(err) => {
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
                        }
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
    use crate::ids::*;
    use crate::model::*;
    use crate::ports::*;
    use async_trait::async_trait;
    use chrono::{DateTime, Utc};

    struct TransientStore;
    #[async_trait]
    impl RunStore for TransientStore {
        async fn renew_lease(
            &self,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: Duration,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            Err(StoreError::Backend {
                message: "transient db blip".to_owned(),
                source: None,
            })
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
        async fn claim_next_task(
            &self,
            _: &WorkerId,
            _: Duration,
            _: DateTime<Utc>,
        ) -> Result<Option<ClaimedTask>, StoreError> {
            unimplemented!()
        }
        async fn record_attempt_started(
            &self,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: &ExternalExecutionId,
            _: DateTime<Utc>,
        ) -> Result<TaskAttempt, StoreError> {
            unimplemented!()
        }
        async fn record_attempt_finished(
            &self,
            _: AttemptId,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: AttemptStatus,
            _: Option<i32>,
            _: Option<CostUsd>,
            _: Option<AttemptErrorKind>,
            _: Option<uuid::Uuid>,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn complete_task_fenced(
            &self,
            _: CompleteTaskTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn fail_task_fenced(
            &self,
            _: FailTaskTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn schedule_retry_fenced(
            &self,
            _: ScheduleRetryTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn sweep_maintenance(
            &self,
            _: DateTime<Utc>,
            _: u32,
        ) -> Result<SweepReport, StoreError> {
            unimplemented!()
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

    #[tokio::test(start_paused = true)]
    async fn self_fences_after_ttl_of_transient_errors() {
        let exec_cancel = CancellationToken::new();
        let heartbeater = LeaseHeartbeater::spawn_inner(
            Arc::new(TransientStore),
            Arc::new(SystemClock),
            TaskId::new(),
            WorkerId::parse("worker-1").unwrap(),
            LeaseEpoch::from_i64(1),
            Duration::from_millis(300),
            exec_cancel.clone(),
        );
        tokio::time::timeout(Duration::from_secs(5), exec_cancel.cancelled())
            .await
            .unwrap();
        assert!(heartbeater.stop_and_check_lost().await);
    }
}
