use crate::error::RunStoreError;
use crate::identity::AuthContext;
use crate::ids::{
    ArtifactId, AttemptId, ExternalExecutionId, LeaseEpoch, RunId, Sha256Hex, StateName, TaskId,
    WorkerId,
};
use crate::model::{
    ApprovalRequest, Artifact, ArtifactSummary, ClaimedTask, CostUsd, IdempotencyPolicy, RunEvent,
    RunLimits, RunStatus, RunSummary, TaskAttempt, TaskStatus, WorkflowRun, WorkflowTask,
};
use crate::ports::{
    ArtifactStore, Clock, CompleteTaskTransition, FailTaskTransition, FinishAttemptRequest,
    LeaseFence, RunQueryStore, RunWorkerStore, ScheduleRetryTransition, SweepReport,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::time::Duration;

/// Deterministic test clock pinned to a single timestamp.
pub struct FixedClock(pub DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

/// Builds a valid baseline [`ClaimedTask`] for unit tests.
///
/// Callers can mutate individual fields on `run`, `task`, or the wrapper
/// to express only the preconditions relevant to their test case.
pub fn test_claimed_task(now: DateTime<Utc>) -> ClaimedTask {
    let run_id = RunId::new();
    let workflow_yaml = "version: \"1\"\n".to_owned();
    let workflow_sha256 = Sha256Hex::digest_bytes(workflow_yaml.as_bytes());
    let lease_owner = WorkerId::parse("worker-1.prod").unwrap();
    let run = WorkflowRun {
        id: run_id,
        tenant_id: uuid::Uuid::nil(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: "test".to_owned(),
        workflow_yaml,
        workflow_sha256,
        repo_url: "https://example.invalid/repo.git".to_owned(),
        repository_id: None,
        environment: std::collections::BTreeMap::new(),
        requested_by: "alice".to_owned(),
        work_item_id: None,
        origin: None,
        change_request_url: None,
        base_commit_sha: crate::ids::CommitSha::parse("deadbeef00000000000000000000000000000000")
            .unwrap(),
        prompt: "noop".to_owned(),
        verify_command: Vec::new(),
        status: RunStatus::Running,
        limits: RunLimits::default(),
        transitions_count: 0,
        active_seconds: 0,
        cost_usd: CostUsd::ZERO,
        created_at: now,
        updated_at: now,
        wall_clock_deadline_at: now + chrono::Duration::hours(1),
    };
    let task = WorkflowTask {
        id: TaskId::new(),
        run_id,
        state_name: StateName::parse("Done").unwrap(),
        visit_index: 1,
        status: TaskStatus::Running,
        idempotency_policy: IdempotencyPolicy::SafeToRepeat,
        input_revision_id: None,
        output_revision_id: None,
        input_json: serde_json::json!({}),
        output_json: None,
        lease_owner: None,
        lease_epoch: LeaseEpoch::from_i64(1),
        lease_expires_at: None,
        next_run_at: None,
        created_at: now,
        updated_at: now,
    };
    ClaimedTask {
        tenant_id: uuid::Uuid::nil(),
        run,
        task,
        input_revision: None,
        lease_owner,
        lease_epoch: LeaseEpoch::from_i64(1),
    }
}

macro_rules! define_stub_trait {
    (
        $(#[$meta:meta])*
        pub trait $stub_trait:ident for $target_trait:ident {
            $(
                $(#[$fn_meta:meta])*
                async fn $name:ident(&self $(, $arg:ident : $ty:ty)* $(,)?) -> $ret:ty;
            )*
        }
    ) => {
        $(#[$meta])*
        #[async_trait]
        pub trait $stub_trait: Send + Sync + 'static {
            $(
                $(#[$fn_meta])*
                async fn $name(&self $(, $arg : $ty)*) -> $ret {
                    let _ = ($($arg,)*);
                    unimplemented!(concat!(
                        stringify!($target_trait),
                        "::",
                        stringify!($name),
                        " not stubbed"
                    ))
                }
            )*
        }

        #[async_trait]
        impl<T: $stub_trait> $target_trait for T {
            $(
                async fn $name(&self $(, $arg : $ty)*) -> $ret {
                    $stub_trait::$name(self $(, $arg)*).await
                }
            )*
        }
    };
}

define_stub_trait! {
    /// Delegating [`RunQueryStore`] test stub: implement only the methods a test exercises;
    /// every other method panics with `unimplemented!`.
    pub trait StubRunQueryStore for RunQueryStore {
        async fn get_run(&self, auth: &AuthContext, run_id: RunId) -> Result<WorkflowRun, RunStoreError>;

        async fn approval_decision_access(&self, auth: &AuthContext, run_id: RunId) -> Result<crate::ports::ApprovalDecisionAccess, RunStoreError>;

        async fn list_runs(&self, auth: &AuthContext, limit: u32, after: Option<crate::ports::RunListCursor>) -> Result<Vec<WorkflowRun>, RunStoreError>;

        async fn list_workflow_runs(&self, auth: &AuthContext, workflow_id: crate::ids::WorkflowId, limit: u32, after: Option<crate::ports::RunListCursor>) -> Result<Vec<WorkflowRun>, RunStoreError>;
        async fn list_runs_by_workflow_sha(
            &self,
            auth: &AuthContext,
            workflow_sha256: &Sha256Hex,
            limit: u32,
        ) -> Result<Vec<RunSummary>, RunStoreError>;

        async fn list_tasks(&self, auth: &AuthContext, run_id: RunId) -> Result<Vec<WorkflowTask>, RunStoreError>;

        async fn list_attempts(&self, auth: &AuthContext, run_id: RunId) -> Result<Vec<crate::model::TaskAttempt>, RunStoreError>;

        async fn get_latest_approval(
            &self,
            auth: &AuthContext,
            run_id: RunId,
        ) -> Result<Option<ApprovalRequest>, RunStoreError>;

        async fn list_events(
            &self,
            auth: &AuthContext,
            run_id: RunId,
            after_seq: i64,
            limit: u32,
        ) -> Result<Vec<RunEvent>, RunStoreError>;

        async fn list_recent_events(
            &self,
            auth: &AuthContext,
            run_id: RunId,
            limit: u32,
        ) -> Result<Vec<RunEvent>, RunStoreError>;

        async fn list_task_output(
            &self,
            auth: &AuthContext,
            run_id: RunId,
            after_seq: i64,
            limit: u32,
        ) -> Result<Vec<crate::model::LiveOutputChunk>, RunStoreError>;

    }
}

define_stub_trait! {
    /// Delegating [`RunWorkerStore`] test stub: implement only the methods a test exercises;
    /// every other method panics with `unimplemented!`.
    pub trait StubRunWorkerStore for RunWorkerStore {
        async fn claim_next_task(
            &self,
            worker_id: &WorkerId,
            lease_ttl: Duration,
            now: DateTime<Utc>,
        ) -> Result<Option<ClaimedTask>, RunStoreError>;

        async fn renew_lease(
            &self,
            fence: &LeaseFence,
            lease_ttl: Duration,
        ) -> Result<(), RunStoreError>;

        async fn record_attempt_skills(
            &self,
            attempt_id: AttemptId,
            fence: &LeaseFence,
            skills: &[crate::skill::ResolvedSkillRef],
        ) -> Result<(), RunStoreError>;

        async fn record_attempt_started(
            &self,
            fence: &LeaseFence,
            external_id: &ExternalExecutionId,
            kind: crate::model::AttemptKind,
            now: DateTime<Utc>,
        ) -> Result<TaskAttempt, RunStoreError>;

        async fn record_attempt_spend(
            &self,
            attempt_id: AttemptId,
            cost_usd: CostUsd,
            llm_debits: &[(uuid::Uuid, CostUsd)],
            now: DateTime<Utc>,
        ) -> Result<(), RunStoreError>;

        async fn record_attempt_finished(
            &self,
            finish: FinishAttemptRequest,
            now: DateTime<Utc>,
        ) -> Result<(), RunStoreError>;

        async fn complete_task_fenced(
            &self,
            transition: CompleteTaskTransition,
            now: DateTime<Utc>,
        ) -> Result<(), RunStoreError>;

        async fn fail_task_fenced(
            &self,
            failure: FailTaskTransition,
            now: DateTime<Utc>,
        ) -> Result<(), RunStoreError>;

        async fn schedule_retry_fenced(
            &self,
            retry: ScheduleRetryTransition,
            now: DateTime<Utc>,
        ) -> Result<(), RunStoreError>;

        async fn sweep_maintenance(
            &self,
            now: DateTime<Utc>,
            batch_limit: u32,
        ) -> Result<SweepReport, RunStoreError>;

        async fn next_claim_due(
            &self,
            now: DateTime<Utc>,
        ) -> Result<Option<Duration>, RunStoreError>;

        async fn next_maintenance_due(
            &self,
            now: DateTime<Utc>,
        ) -> Result<Option<Duration>, RunStoreError>;
    }
}

define_stub_trait! {
    /// Delegating [`ArtifactStore`] test stub: implement only the methods a test exercises;
    /// every other method panics with `unimplemented!`.
    pub trait StubArtifactStore for ArtifactStore {
        async fn get_artifact(
            &self,
            auth: &AuthContext,
            artifact_id: ArtifactId,
        ) -> Result<Artifact, RunStoreError>;


        async fn list_artifact_summaries(
            &self,
            auth: &AuthContext,
            run_id: RunId,
        ) -> Result<Vec<ArtifactSummary>, RunStoreError>;
    }
}

/// No-op [`ArtifactStore`] stub for tests that never access artifacts.
pub struct StubArtifacts;

impl StubArtifactStore for StubArtifacts {}
