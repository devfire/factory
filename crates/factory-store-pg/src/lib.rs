mod approvals;
mod artifacts;
mod claim;
mod db;
mod events;
mod failures;
mod fence;
mod identity;
mod identity_admin;
mod identity_helpers;
mod intake;
mod leases;
mod llm_bindings;
mod llm_oauth;
mod llm_providers;
mod llm_run_snapshot;
mod maintenance;
mod mapping;
mod mcp_servers;
mod prune;
mod queries;
mod queue_stats;
mod repositories;
mod retry;
mod runs;
mod skills;
mod spend;
mod task_output;
mod transitions;
mod workflow_rows;
mod workflows;

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{
    ApprovalId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RunId, Sha256Hex,
    TaskId, WorkerId, WorkflowId,
};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, ClaimedTask, CostUsd, CreateRunRequest, IdempotentOutcome,
    LiveOutputChunk, OutputChunk, RunEvent, RunSummary, TaskAttempt, WorkflowRun, WorkflowTask,
};
use factory_core::ports::{
    CompleteTaskTransition, FailTaskTransition, FinishAttemptRequest, RunControlStore,
    RunQueryStore, RunWorkerStore, ScheduleRetryTransition, SweepReport,
};
use sqlx::PgPool;

use crate::db::map_sqlx_err;
use crate::retry::retry_on_deadlock;
pub use crate::events::{ListenerLiveness, PG_EVENTS_CHANNEL, PgEventBus};

/// PostgreSQL-backed implementation of the run ports and `ArtifactStore`.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Runs embedded `SQLx` migrations against the configured PostgreSQL database.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::Backend` wrapping the migration error when the
    /// embedded migrations fail to run against the configured database.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| StoreError::Backend {
                message: format!("database migration failed: {e}"),
                source: Some(Box::new(e)),
            })
    }

    /// Counts tenant rows (used by the `--allow-local-repos` startup gate).
    ///
    /// # Errors
    ///
    /// Returns `StoreError` when the count query fails.
    pub async fn count_tenants(&self) -> Result<i64, StoreError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)
    }

    /// Lightweight connectivity check for `/readyz`.
    ///
    /// # Errors
    ///
    /// Returns `StoreError` when the `SELECT 1` connectivity probe fails,
    /// for example because the database is unreachable.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}

#[async_trait]
impl RunControlStore for PgStore {
    async fn create_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        self.create_run_idempotent_impl(auth, idempotency_key, req, now)
            .await
    }

    async fn decide_approval_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        approval_id: ApprovalId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, StoreError> {
        self.decide_approval_idempotent_impl(
            auth,
            idempotency_key,
            run_id,
            approval_id,
            decision,
            now,
        )
        .await
    }
}

#[async_trait]
impl RunQueryStore for PgStore {
    async fn list_task_output(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<LiveOutputChunk>, StoreError> {
        self.list_task_output_impl(auth, run_id, after_seq, limit)
            .await
    }

    async fn get_run(&self, auth: &AuthContext, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        self.get_run_impl(auth, run_id).await
    }

    async fn list_runs(
        &self,
        auth: &AuthContext,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError> {
        self.list_runs_impl(auth, limit, offset).await
    }

    async fn list_workflow_runs(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WorkflowRun>, StoreError> {
        self.list_workflow_runs_impl(auth, workflow_id, limit, offset)
            .await
    }

    async fn list_run_summaries(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<RunSummary>, StoreError> {
        self.list_run_summaries_impl(auth, limit).await
    }

    async fn list_runs_by_workflow_sha(
        &self,
        auth: &AuthContext,
        workflow_sha256: &Sha256Hex,
        limit: u32,
    ) -> Result<Vec<RunSummary>, StoreError> {
        self.list_runs_by_workflow_sha_impl(auth, workflow_sha256, limit)
            .await
    }

    async fn count_distinct_inline_snapshot_shas(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.count_distinct_inline_snapshot_shas_impl(auth, limit)
            .await
    }

    async fn list_tasks(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, StoreError> {
        self.list_tasks_impl(auth, run_id).await
    }

    async fn list_attempts(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<factory_core::model::TaskAttempt>, StoreError> {
        self.list_attempts_impl(auth, run_id).await
    }

    async fn get_task(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
    ) -> Result<WorkflowTask, StoreError> {
        self.get_task_impl(auth, run_id, task_id).await
    }

    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        self.get_latest_approval_impl(auth, run_id).await
    }

    async fn list_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        self.list_events_impl(auth, run_id, after_seq, limit).await
    }

    async fn list_recent_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        self.list_recent_events_impl(auth, run_id, limit).await
    }
}

#[async_trait]
impl RunWorkerStore for PgStore {
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        self.claim_next_task_impl(worker_id, lease_ttl, now).await
    }

    async fn renew_lease(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        lease_ttl: Duration,
    ) -> Result<(), StoreError> {
        self.renew_lease_impl(task_id, lease_owner, lease_epoch, lease_ttl)
            .await
    }

    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        external_id: &ExternalExecutionId,
        kind: factory_core::model::AttemptKind,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        self.record_attempt_started_impl(task_id, lease_owner, lease_epoch, external_id, kind, now)
            .await
    }

    async fn record_attempt_finished(
        &self,
        finish: FinishAttemptRequest,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.record_attempt_finished_impl(finish, now).await
    }

    async fn record_attempt_skills(
        &self,
        attempt_id: AttemptId,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        skills: &[factory_core::skill::ResolvedSkillRef],
    ) -> Result<(), StoreError> {
        self.record_attempt_skills_impl(attempt_id, task_id, lease_owner, lease_epoch, skills)
            .await
    }

    async fn record_attempt_mcp_servers(
        &self,
        attempt_id: AttemptId,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        servers: &[factory_core::mcp::ResolvedMcpServerRef],
    ) -> Result<(), StoreError> {
        self.record_attempt_mcp_servers_impl(attempt_id, task_id, lease_owner, lease_epoch, servers)
            .await
    }

    async fn record_attempt_spend(
        &self,
        attempt_id: AttemptId,
        cost_usd: CostUsd,
        llm_debits: &[(uuid::Uuid, CostUsd)],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        // The debit is one-shot (`cost_usd IS NULL`), so rerunning the
        // whole transaction after a deadlock abort cannot double-count
        // (#316.2).
        retry_on_deadlock(|| {
            self.record_attempt_spend_impl(attempt_id, cost_usd, llm_debits, now)
        })
        .await
    }

    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.complete_task_fenced_impl(transition, now).await
    }

    async fn fail_task_fenced(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.fail_task_fenced_impl(failure, now).await
    }

    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.schedule_retry_fenced_impl(retry, now).await
    }

    async fn append_attempt_output(
        &self,
        attempt_id: AttemptId,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        chunks: &[OutputChunk],
        keep_bytes: usize,
    ) -> Result<(), StoreError> {
        self.append_attempt_output_impl(
            attempt_id,
            task_id,
            lease_owner,
            lease_epoch,
            chunks,
            keep_bytes,
        )
        .await
    }

    async fn next_maintenance_due(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Duration>, StoreError> {
        self.next_maintenance_due_impl(now).await
    }

    async fn sweep_maintenance(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, StoreError> {
        self.sweep_maintenance_impl(now, batch_limit).await
    }
}
