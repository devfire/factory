use crate::error::StoreError;
use crate::identity::AuthContext;
use crate::ids::{
    ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RelativeArtifactPath,
    RevisionId, RunId, Sha256Hex, StateName, TaskId, WorkerId,
};
use crate::model::{
    ApprovalDecision, ApprovalRequest, Artifact, ArtifactSummary, AttemptErrorKind, AttemptStatus,
    ClaimedTask, CostUsd, CreateRunRequest, IdempotencyPolicy, IdempotentOutcome, RunEvent,
    RunLimits, RunStatus, TaskAttempt, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use crate::ports::{
    ArtifactStore, Clock, CompleteTaskTransition, FailTaskTransition, RunStore,
    ScheduleRetryTransition, SweepReport,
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
    /// Delegating [`RunStore`] test stub: implement only the methods a test exercises;
    /// every other method panics with `unimplemented!`.
    pub trait StubRunStore for RunStore {
        async fn create_run_idempotent(
            &self,
            auth: &AuthContext,
            idempotency_key: &IdempotencyKey,
            req: &CreateRunRequest,
            now: DateTime<Utc>,
        ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError>;

        async fn claim_next_task(
            &self,
            worker_id: &WorkerId,
            lease_ttl: Duration,
            now: DateTime<Utc>,
        ) -> Result<Option<ClaimedTask>, StoreError>;

        async fn renew_lease(
            &self,
            task_id: TaskId,
            lease_owner: &WorkerId,
            lease_epoch: LeaseEpoch,
            lease_ttl: Duration,
            now: DateTime<Utc>,
        ) -> Result<(), StoreError>;

        async fn record_attempt_skills(
            &self,
            attempt_id: crate::ids::AttemptId,
            task_id: TaskId,
            lease_owner: &WorkerId,
            lease_epoch: LeaseEpoch,
            skills: &[crate::skill::ResolvedSkillRef],
        ) -> Result<(), StoreError>;

        async fn record_attempt_started(
            &self,
            task_id: TaskId,
            lease_owner: &WorkerId,
            lease_epoch: LeaseEpoch,
            external_id: &ExternalExecutionId,
            now: DateTime<Utc>,
        ) -> Result<TaskAttempt, StoreError>;

        async fn record_attempt_spend(
            &self,
            attempt_id: AttemptId,
            cost_usd: CostUsd,
            llm_debits: &[(uuid::Uuid, CostUsd)],
            now: DateTime<Utc>,
        ) -> Result<(), StoreError>;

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
        ) -> Result<(), StoreError>;

        async fn complete_task_fenced(
            &self,
            transition: CompleteTaskTransition,
            now: DateTime<Utc>,
        ) -> Result<(), StoreError>;

        async fn fail_task_fenced(
            &self,
            failure: FailTaskTransition,
            now: DateTime<Utc>,
        ) -> Result<(), StoreError>;

        async fn schedule_retry_fenced(
            &self,
            retry: ScheduleRetryTransition,
            now: DateTime<Utc>,
        ) -> Result<(), StoreError>;

        async fn sweep_maintenance(
            &self,
            now: DateTime<Utc>,
            batch_limit: u32,
        ) -> Result<SweepReport, StoreError>;

        async fn decide_approval_idempotent(
            &self,
            auth: &AuthContext,
            idempotency_key: &IdempotencyKey,
            run_id: RunId,
            decision: &ApprovalDecision,
            now: DateTime<Utc>,
        ) -> Result<ApprovalRequest, StoreError>;

        async fn get_run(&self, auth: &AuthContext, run_id: RunId) -> Result<WorkflowRun, StoreError>;

        async fn list_runs(&self, auth: &AuthContext, limit: u32) -> Result<Vec<WorkflowRun>, StoreError>;

        async fn list_tasks(&self, auth: &AuthContext, run_id: RunId) -> Result<Vec<WorkflowTask>, StoreError>;

        async fn get_latest_approval(
            &self,
            auth: &AuthContext,
            run_id: RunId,
        ) -> Result<Option<ApprovalRequest>, StoreError>;

        async fn list_events(
            &self,
            auth: &AuthContext,
            run_id: RunId,
            after_seq: i64,
            limit: u32,
        ) -> Result<Vec<RunEvent>, StoreError>;

        async fn get_revision(
            &self,
            auth: &AuthContext,
            revision_id: RevisionId,
        ) -> Result<WorkspaceRevision, StoreError>;
    }
}

define_stub_trait! {
    /// Delegating [`ArtifactStore`] test stub: implement only the methods a test exercises;
    /// every other method panics with `unimplemented!`.
    pub trait StubArtifactStore for ArtifactStore {
        #[allow(clippy::too_many_arguments)]
        async fn put_artifact(
            &self,
            auth: &AuthContext,
            run_id: RunId,
            task_id: TaskId,
            logical_path: RelativeArtifactPath,
            content_type: &str,
            body: Vec<u8>,
            now: DateTime<Utc>,
        ) -> Result<Artifact, StoreError>;

        async fn get_artifact(
            &self,
            auth: &AuthContext,
            artifact_id: ArtifactId,
        ) -> Result<Artifact, StoreError>;

        async fn list_artifacts(
            &self,
            auth: &AuthContext,
            run_id: RunId,
        ) -> Result<Vec<Artifact>, StoreError>;

        async fn list_artifact_summaries(
            &self,
            auth: &AuthContext,
            run_id: RunId,
        ) -> Result<Vec<ArtifactSummary>, StoreError>;
    }
}

/// No-op [`ArtifactStore`] stub for tests that never access artifacts.
pub struct StubArtifacts;

impl StubArtifactStore for StubArtifacts {}
