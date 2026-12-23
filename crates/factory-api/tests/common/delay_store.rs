#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{
    AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RevisionId, RunId, TaskId, WorkerId,
};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd,
    CreateRunRequest, IdempotentOutcome, RunEvent, TaskAttempt, WorkflowRun, WorkflowTask,
    WorkspaceRevision,
};
use factory_core::ports::{
    CompleteTaskTransition, FailTaskTransition, RunStore, ScheduleRetryTransition, SweepReport,
};
use factory_store_pg::PgStore;
use tokio::sync::Notify;

/// Wrapper around `PgStore` that pauses `get_run` until notified, for deterministic shutdown tests.
pub struct DelayStore {
    pub inner: Arc<PgStore>,
    pub entered: Arc<Notify>,
    pub release: Arc<Notify>,
}

#[async_trait]
impl RunStore for DelayStore {
    async fn create_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        self.inner
            .create_run_idempotent(auth, idempotency_key, req, now)
            .await
    }
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        self.inner.claim_next_task(worker_id, lease_ttl, now).await
    }
    async fn renew_lease(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner
            .renew_lease(task_id, lease_owner, lease_epoch, lease_ttl, now)
            .await
    }
    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        external_id: &ExternalExecutionId,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        self.inner
            .record_attempt_started(task_id, lease_owner, lease_epoch, external_id, now)
            .await
    }
    async fn record_attempt_spend(
        &self,
        attempt_id: AttemptId,
        cost_usd: CostUsd,
        llm_debits: &[(uuid::Uuid, CostUsd)],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner
            .record_attempt_spend(attempt_id, cost_usd, llm_debits, now)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn record_attempt_finished(
        &self,
        attempt_id: AttemptId,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        status: AttemptStatus,
        exit_code: Option<i32>,
        error_kind: Option<AttemptErrorKind>,
        llm_provider_id: Option<uuid::Uuid>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner
            .record_attempt_finished(
                attempt_id,
                task_id,
                lease_owner,
                lease_epoch,
                status,
                exit_code,
                error_kind,
                llm_provider_id,
                now,
            )
            .await
    }
    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner.complete_task_fenced(transition, now).await
    }
    async fn fail_task_fenced(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner.fail_task_fenced(failure, now).await
    }
    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner.schedule_retry_fenced(retry, now).await
    }
    async fn sweep_maintenance(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, StoreError> {
        self.inner.sweep_maintenance(now, batch_limit).await
    }
    async fn decide_approval_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError> {
        self.inner
            .decide_approval_idempotent(auth, idempotency_key, run_id, decision, now)
            .await
    }
    async fn get_run(&self, auth: &AuthContext, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        self.entered.notify_one();
        self.release.notified().await;
        self.inner.get_run(auth, run_id).await
    }
    async fn list_runs(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError> {
        self.inner.list_runs(auth, limit).await
    }
    async fn count_distinct_inline_snapshot_shas(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.inner
            .count_distinct_inline_snapshot_shas(auth, limit)
            .await
    }
    async fn list_tasks(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, StoreError> {
        self.inner.list_tasks(auth, run_id).await
    }
    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        self.inner.get_latest_approval(auth, run_id).await
    }
    async fn list_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        self.inner.list_events(auth, run_id, after_seq, limit).await
    }
    async fn get_revision(
        &self,
        auth: &AuthContext,
        revision_id: RevisionId,
    ) -> Result<WorkspaceRevision, StoreError> {
        self.inner.get_revision(auth, revision_id).await
    }
}
