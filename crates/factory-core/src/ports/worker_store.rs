//! Worker-plane run port: task claims, leases, attempts, fenced transitions
//! and maintenance sweeps.

use super::{
    CompleteTaskTransition, FailTaskTransition, LeaseFence, ScheduleRetryTransition, SweepReport,
};
use crate::error::RunStoreError;
use crate::ids::{AttemptId, ExternalExecutionId, RunId, WorkerId};
use crate::model::{
    AttemptErrorKind, AttemptKind, AttemptStatus, ClaimedTask, CostUsd, OutputChunk, TaskAttempt,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::time::Duration;

/// Outcome of one attempt, fenced by the lease that ran it.
#[derive(Debug, Clone)]
pub struct FinishAttemptRequest {
    pub attempt_id: AttemptId,
    pub fence: LeaseFence,
    pub status: AttemptStatus,
    pub exit_code: Option<i32>,
    pub error_kind: Option<AttemptErrorKind>,
    /// Pinned LLM connection for single-provider grants (issue #52
    /// Phase 2 spend-ledger attribution); `None` otherwise.
    pub llm_provider_id: Option<uuid::Uuid>,
}

/// Worker-plane port: everything a worker writes while owning a task lease,
/// plus the leaderless maintenance sweep.
#[async_trait]
pub trait RunWorkerStore: Send + Sync + 'static {
    /// Atomically claims the next `Ready` task using `FOR UPDATE SKIP LOCKED`,
    /// incrementing `lease_epoch` and setting `lease_expires_at`. The expiry
    /// comes from the store's clock, never `now`, so worker skew cannot move it.
    ///
    /// Selection is fair across tenants: the one with the fewest running tasks
    /// goes first, then the one served least recently, then the oldest task. A
    /// newly backlogged tenant therefore gets one of the next slots to free up.
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, RunStoreError>;

    /// Renews a task's lease if `(lease_owner, lease_epoch)` still match.
    async fn renew_lease(
        &self,
        fence: &LeaseFence,
        lease_ttl: Duration,
    ) -> Result<(), RunStoreError>;

    /// Persists execution intent before launching an external harness.
    ///
    /// `kind` says whether this attempt invokes an agent; only `Agent`
    /// attempts count toward `max_agent_invocations`. Implementations may
    /// commit a run/task failure before returning
    /// `Err(RunStoreError::BudgetExceeded)` (the budget check and failure
    /// commit are one transaction); callers must not retry the call as if
    /// nothing was recorded.
    async fn record_attempt_started(
        &self,
        fence: &LeaseFence,
        external_id: &ExternalExecutionId,
        kind: AttemptKind,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError>;

    /// Records the completion of a `TaskAttempt` only while the caller's lease
    /// still holds the task and the attempt is still `running`; otherwise
    /// returns `RunStoreError::StaleLease` without touching the attempt row.
    async fn record_attempt_finished(
        &self,
        finish: FinishAttemptRequest,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;

    /// Records the resolved skills (`[{"name", "sha256"}]`) mounted for a
    /// running attempt, fenced by `(lease_owner, lease_epoch)`. The
    /// default implementation drops the audit record; durable stores
    /// override it (the PG store persists `task_attempts.skills_json`).
    async fn record_attempt_skills(
        &self,
        _attempt_id: AttemptId,
        _fence: &LeaseFence,
        _skills: &[crate::skill::ResolvedSkillRef],
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    /// Records the resolved MCP servers granted to a running attempt,
    /// fenced by `(lease_owner, lease_epoch)`. Default drops the audit
    /// record (like [`Self::record_attempt_skills`]); durable stores override.
    async fn record_attempt_mcp_servers(
        &self,
        _attempt_id: AttemptId,
        _fence: &LeaseFence,
        _servers: &[crate::mcp::ResolvedMcpServerRef],
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    /// Appends live output of a running attempt, fenced by
    /// `(lease_owner, lease_epoch)`, keeping at most `keep_bytes` of the
    /// attempt. Default drops it, like the audit records above; durable
    /// stores override.
    async fn append_attempt_output(
        &self,
        _attempt_id: AttemptId,
        _fence: &LeaseFence,
        _chunks: &[OutputChunk],
        _keep_bytes: usize,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    /// Stores trace spans of an attempt and adds their model calls to its
    /// usage totals. Not lease-fenced, so a cancelled or reclaimed attempt
    /// keeps its last spans, and idempotent per span id: a resent batch
    /// changes nothing. Default drops them; durable stores override.
    async fn append_trace_spans(
        &self,
        _attempt_id: AttemptId,
        _spans: &[crate::trace::SpanRecord],
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    /// Makes the trace export of an attempt due at once, now that its spans,
    /// spend and transcript are stored. An export already sent is sent again.
    /// Default does nothing: only durable stores queue exports.
    async fn release_attempt_export(&self, _attempt_id: AttemptId) -> Result<(), RunStoreError> {
        Ok(())
    }

    /// Adds observed spend to the attempt, its run and each LLM connection in
    /// one transaction. Not lease-fenced (the money is spent whoever owns the
    /// task now) and idempotent per attempt: repeat calls change nothing.
    async fn record_attempt_spend(
        &self,
        attempt_id: AttemptId,
        cost_usd: CostUsd,
        llm_debits: &[(uuid::Uuid, CostUsd)],
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;

    /// Records a change-request URL a harness created, unfenced like
    /// [`Self::record_attempt_spend`]: the pull request exists even when
    /// the run was cancelled and the lease fenced, so it must be recorded
    /// rather than discarded. Keeps the first non-empty URL. Default
    /// drops it; durable stores override.
    async fn record_published_change_request(
        &self,
        _run_id: RunId,
        _url: &str,
        _now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    /// Atomically commits a fenced task completion, optional output revision,
    /// next task / approval gate / run finish, and appends `run_events`.
    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;

    /// Atomically fails a fenced task and its run. `OutcomeUnknown` records
    /// on the task that side effects may have happened; the run still fails,
    /// as on lease expiry, for an operator to check and resubmit.
    async fn fail_task_fenced(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;

    /// Atomically transitions a fenced running task to `RetryScheduled` with `next_run_at`,
    /// or fails the task and its run when the run budget is already spent.
    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;

    /// Runs atomic maintenance sweeps (no leader election): reclaim expired leases, promote
    /// due retries, expire pending approvals, and enforce `wall_clock_deadline_at`.
    async fn sweep_maintenance(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, RunStoreError>;

    /// How long until a ready task can be claimed: zero when one is ready
    /// now (another transaction holds it), the remaining quarantine when all
    /// are set aside, `None` when no task is ready.
    async fn next_claim_due(&self, now: DateTime<Utc>) -> Result<Option<Duration>, RunStoreError>;

    /// How long until [`Self::sweep_maintenance`] next has something to
    /// reclaim, promote or expire; `None` when nothing is scheduled.
    async fn next_maintenance_due(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Duration>, RunStoreError>;
}
