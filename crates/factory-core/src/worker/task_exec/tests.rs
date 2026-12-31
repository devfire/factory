use super::skills::resolve_and_record_task_skills;
use super::*;
use crate::error::{HarnessError, SkillStoreError};
use crate::ids::SkillId;
use crate::ids::{AttemptId, TaskId};
use crate::model::{CostUsd, NetworkAccess, OutputByteLimit, TaskAttempt, WorkspaceMode};
use crate::ports::{
    CompleteTaskTransition, FinishAttemptRequest, HarnessRunner, RunQueryStore, RunWorkerStore,
    ScheduleRetryTransition, SkillStore,
};
use crate::skill::ResolvedSkillRef;
use crate::skill::{Skill, SkillSnapshotEntry};
use crate::test_support::{
    FixedClock, StubArtifacts, StubRunQueryStore, StubRunWorkerStore, test_claimed_task,
};
use crate::worker::WorkerConfig;
use async_trait::async_trait;
use chrono::Utc;
use std::sync::Mutex;

struct RecordingStore {
    recorded: Mutex<Vec<Vec<ResolvedSkillRef>>>,
}

impl StubRunQueryStore for RecordingStore {}

#[async_trait]
impl StubRunWorkerStore for RecordingStore {
    async fn record_attempt_skills(
        &self,
        _: AttemptId,
        _: &crate::ports::LeaseFence,
        skills: &[ResolvedSkillRef],
    ) -> Result<(), RunStoreError> {
        self.recorded.lock().unwrap().push(skills.to_vec());
        Ok(())
    }
}

struct FakeSkillStore {
    /// `None` makes every load fail with a transient backend error.
    snapshot: Option<Vec<SkillSnapshotEntry>>,
}

#[async_trait]
impl SkillStore for FakeSkillStore {
    async fn create_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: &crate::skill::CreateSkillRequest,
        _: DateTime<Utc>,
    ) -> Result<Skill, SkillStoreError> {
        unimplemented!()
    }
    async fn patch_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: SkillId,
        _: &crate::skill::PatchSkillRequest,
        _: DateTime<Utc>,
    ) -> Result<Skill, SkillStoreError> {
        unimplemented!()
    }
    async fn delete_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: SkillId,
        _: DateTime<Utc>,
    ) -> Result<(), SkillStoreError> {
        unimplemented!()
    }
    async fn get_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: SkillId,
    ) -> Result<Skill, SkillStoreError> {
        unimplemented!()
    }
    async fn list_skills(
        &self,
        _: &crate::identity::AuthContext,
        _: u32,
        _: Option<crate::ports::SkillListCursor>,
    ) -> Result<Vec<Skill>, SkillStoreError> {
        unimplemented!()
    }
    async fn load_run_skills(
        &self,
        _: uuid::Uuid,
        _: crate::ids::RunId,
    ) -> Result<Vec<SkillSnapshotEntry>, SkillStoreError> {
        self.snapshot
            .clone()
            .ok_or_else(|| SkillStoreError::Backend {
                message: "db blip".to_owned(),
                source: None,
            })
    }
}

struct StubHarness;
#[async_trait]
impl HarnessRunner for StubHarness {
    async fn execute(
        &self,
        _: crate::model::HarnessRequest,
        _: Instant,
        _: CancellationToken,
        _: crate::model::OutputSink,
        _: crate::trace::TraceSink,
    ) -> Result<crate::model::TaskOutcome, HarnessError> {
        unimplemented!()
    }
}

fn snapshot_entry(name: &str) -> SkillSnapshotEntry {
    SkillSnapshotEntry {
        skill_id: SkillId::new(),
        blob_id: uuid::Uuid::new_v4(),
        name: name.to_owned(),
        description: "demo".to_owned(),
        body: format!("# {name}\n"),
    }
}

fn omp_request(skills: Option<Vec<String>>) -> crate::model::HarnessRequest {
    crate::model::HarnessRequest {
        run_id: crate::ids::RunId::new(),
        task_id: TaskId::new(),
        tenant_id: uuid::Uuid::nil(),
        external_id: ExternalExecutionId::fresh(),
        repo_url: "https://example.com/repo.git".to_owned(),
        repository: None,
        requested_by: "alice".to_owned(),
        work_origin: None,
        base_commit: crate::ids::CommitSha::parse("abc1234000000000000000000000000000000000")
            .unwrap(),
        input_commit: crate::ids::CommitSha::parse("abc1234000000000000000000000000000000000")
            .unwrap(),
        input_ref: None,
        workspace_mode: WorkspaceMode::ReadOnly,
        network_access: NetworkAccess::Disabled,
        command: HarnessCommand::OmpYolo {
            prompt: "hi".to_owned(),
            model: "anthropic/claude-sonnet-4-5".to_owned(),
            llm_provider_ref: None,
            mcp_servers: Vec::new(),
            skills,
            max_cost_usd: CostUsd::from_usd_whole(5),
            max_time: Duration::from_mins(1),
            output_schema: None,
            max_output_bytes: OutputByteLimit::try_new(1024).unwrap(),
        },
        input_files: Vec::new(),
        expected_output_artifacts: Vec::new(),
        publish_revision_ref: None,
        change_request: None,
        llm_credentials: Vec::new(),
        mcp_servers: Vec::new(),
        skills: Vec::new(),
    }
}

fn test_deps<S: RunWorkerStore + RunQueryStore>(
    store: Arc<S>,
    skills: Option<Arc<dyn SkillStore>>,
) -> (WorkerDeps, ClaimedTask, TaskAttempt) {
    let now = Utc::now();
    let claimed = test_claimed_task(now);
    let attempt = TaskAttempt {
        id: AttemptId::new(),
        task_id: claimed.task.id,
        attempt_number: 1,
        retry_attempt_number: 1,
        external_execution_id: ExternalExecutionId::fresh(),
        status: crate::model::AttemptStatus::Running,
        exit_code: None,
        cost_usd: None,
        error_kind: None,
        started_at: now,
        finished_at: None,
    };
    let deps = WorkerDeps {
        config: WorkerConfig::default_for(claimed.lease_owner.clone()),
        queries: store.clone(),
        store,
        artifacts: Arc::new(StubArtifacts),
        harness: Arc::new(StubHarness),
        clock: Arc::new(FixedClock(now)),
        llm: None,
        mcp: None,
        skills,
        repositories: None,
        events: std::sync::Arc::new(crate::events::BroadcastEventBus::default()),
    };
    (deps, claimed, attempt)
}

#[tokio::test]
async fn explicit_skills_resolve_materialize_and_record() {
    let store = Arc::new(RecordingStore {
        recorded: Mutex::new(Vec::new()),
    });
    let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore {
        snapshot: Some(vec![snapshot_entry("alpha"), snapshot_entry("beta")]),
    });
    let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
    let mut req = omp_request(Some(vec!["beta".to_owned()]));
    let result = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
    assert!(result.is_ok());
    assert_eq!(req.skills.len(), 1);
    assert_eq!(req.skills[0].name, "beta");
    assert!(req.skills[0].skill_md.contains("name: beta"));
    let recorded = store.recorded.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0][0].name, "beta");
    assert_eq!(
        recorded[0][0].sha256,
        crate::ids::Sha256Hex::digest_bytes(req.skills[0].skill_md.as_bytes())
    );
}

#[tokio::test]
async fn missing_snapshot_skill_fails_closed_without_recording() {
    let store = Arc::new(RecordingStore {
        recorded: Mutex::new(Vec::new()),
    });
    let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore {
        snapshot: Some(vec![snapshot_entry("alpha")]),
    });
    let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
    let mut req = omp_request(Some(vec!["nope".to_owned()]));
    let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("nope"), "{err}");
    assert!(matches!(req.skills.as_slice(), []));
    assert!(store.recorded.lock().unwrap().is_empty());
}

fn db_blip() -> RunStoreError {
    RunStoreError::Backend {
        message: "db blip".to_owned(),
        source: None,
    }
}

/// Accepts only a scheduled retry: failing the task is not stubbed.
struct BlipStore {
    attempt_start_fails: bool,
    attempt_number: u32,
    retry_attempt_number: u32,
    retries: Mutex<Vec<String>>,
    finished_error_kinds: Mutex<Vec<Option<AttemptErrorKind>>>,
}

impl StubRunQueryStore for BlipStore {}

#[async_trait]
impl StubRunWorkerStore for BlipStore {
    async fn record_attempt_started(
        &self,
        fence: &crate::ports::LeaseFence,
        external_id: &ExternalExecutionId,
        _kind: crate::model::AttemptKind,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        if self.attempt_start_fails {
            return Err(db_blip());
        }
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id: fence.task_id,
            attempt_number: self.attempt_number,
            retry_attempt_number: self.retry_attempt_number,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        finish: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        self.finished_error_kinds
            .lock()
            .unwrap()
            .push(finish.error_kind);
        Ok(())
    }

    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        self.retries.lock().unwrap().push(retry.error_code);
        Ok(())
    }
}

/// Store whose `record_attempt_finished` reports a fenced lease (#465).
struct StaleFinishStore;

impl StubRunQueryStore for StaleFinishStore {}

#[async_trait]
impl StubRunWorkerStore for StaleFinishStore {
    async fn record_attempt_started(
        &self,
        fence: &crate::ports::LeaseFence,
        external_id: &ExternalExecutionId,
        _kind: crate::model::AttemptKind,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id: fence.task_id,
            attempt_number: 1,
            retry_attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        finish: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Err(RunStoreError::StaleLease {
            task_id: finish.fence.task_id,
            expected: finish.fence.lease_epoch,
        })
    }
}

#[tokio::test]
async fn stale_lease_on_record_attempt_finished_is_ok_not_a_worker_error() {
    // #465: cancelling just before the step finishes fences the lease;
    // recording the finished attempt then fails stale and must be
    // treated as "no longer ours", not propagated as a store error.
    let store = Arc::new(StaleFinishStore);
    let (mut deps, claimed, _) = test_deps(store, None);
    deps.harness = Arc::new(FailingHarness {
        make_error: Box::new(|| HarnessError::launch_failed("boom".to_owned(), false)),
    });
    let (workflow, _) = dsl_exec::parse_workflow(
        "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: T\nstates:\n  T:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      workspace: writable_worktree\n      network: disabled\n    end: true\n",
    )
    .unwrap();
    let factory_dsl::StateDef::Task(task_state) = &workflow.states["T"] else {
        panic!("T is a task state");
    };
    execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn preflight_blip_retries_tasks_that_require_reconciliation() {
    for (action, attempt_start_fails, error_code) in [
        ("kind: git_publish", true, "PrepareFailed"),
        (
            "kind: omp_yolo\n      prompt: p\n      model: anthropic/claude-sonnet-4-5",
            false,
            "HarnessError",
        ),
    ] {
        let store = Arc::new(BlipStore {
            attempt_start_fails,
            attempt_number: 1,
            retry_attempt_number: 1,
            retries: Mutex::new(Vec::new()),
            finished_error_kinds: Mutex::new(Vec::new()),
        });
        let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore { snapshot: None });
        let (deps, mut claimed, _) = test_deps(store.clone(), Some(skill_store));
        claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
        let (workflow, _) = dsl_exec::parse_workflow(&format!(
            "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: T\nstates:\n  T:\n    type: task\n    action:\n      {action}\n    end: true\n"
        ))
        .unwrap();
        let factory_dsl::StateDef::Task(task_state) = &workflow.states["T"] else {
            panic!("T is a task state");
        };

        execute_dsl_task_state(
            &deps,
            &claimed,
            &workflow,
            task_state,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(*store.retries.lock().unwrap(), [error_code], "{action}");
    }
}

#[tokio::test]
async fn preflight_failure_records_prepare_failed_and_ignores_inflated_attempt_number() {
    // Issue #386: a pre-flight failure (skills load here) never invoked
    // the harness, so it must record `PrepareFailed` (excluded from
    // `max_agent_invocations`) and must not consume `max_attempts`:
    // even with the unique `attempt_number` inflated by prior
    // non-real attempts, `retry_attempt_number = 1` still retries.
    let store = Arc::new(BlipStore {
        attempt_start_fails: false,
        attempt_number: 10,
        retry_attempt_number: 1,
        retries: Mutex::new(Vec::new()),
        finished_error_kinds: Mutex::new(Vec::new()),
    });
    let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore { snapshot: None });
    let (deps, mut claimed, _) = test_deps(store.clone(), Some(skill_store));
    claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
    let (workflow, _) = dsl_exec::parse_workflow(
        "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: T\nstates:\n  T:\n    type: task\n    action:\n      kind: omp_yolo\n      prompt: p\n      model: anthropic/claude-sonnet-4-5\n    end: true\n",
    )
    .unwrap();
    let factory_dsl::StateDef::Task(task_state) = &workflow.states["T"] else {
        panic!("T is a task state");
    };

    execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(
        *store.finished_error_kinds.lock().unwrap(),
        [Some(AttemptErrorKind::PrepareFailed)]
    );
    assert_eq!(*store.retries.lock().unwrap(), ["HarnessError"]);
}

struct CommitBlipStore {
    spend_calls: std::sync::atomic::AtomicUsize,
    finish_calls: std::sync::atomic::AtomicUsize,
    complete_calls: std::sync::atomic::AtomicUsize,
    completed: std::sync::atomic::AtomicUsize,
}

impl CommitBlipStore {
    fn new() -> Self {
        Self {
            spend_calls: std::sync::atomic::AtomicUsize::new(0),
            finish_calls: std::sync::atomic::AtomicUsize::new(0),
            complete_calls: std::sync::atomic::AtomicUsize::new(0),
            completed: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn blip(count: &std::sync::atomic::AtomicUsize) -> Result<(), RunStoreError> {
        if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            Err(db_blip())
        } else {
            Ok(())
        }
    }
}

impl StubRunQueryStore for CommitBlipStore {}

#[async_trait]
impl StubRunWorkerStore for CommitBlipStore {
    async fn renew_lease(
        &self,
        _: &crate::ports::LeaseFence,
        _: Duration,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        fence: &crate::ports::LeaseFence,
        external_id: &ExternalExecutionId,
        _kind: crate::model::AttemptKind,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id: fence.task_id,
            attempt_number: 1,
            retry_attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Self::blip(&self.spend_calls)
    }

    async fn record_attempt_finished(
        &self,
        _: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Self::blip(&self.finish_calls)
    }

    async fn complete_task_fenced(
        &self,
        _: CompleteTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let res = Self::blip(&self.complete_calls);
        if res.is_ok() {
            self.completed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        res
    }
}

struct CountingHarness {
    executions: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl HarnessRunner for CountingHarness {
    async fn execute(
        &self,
        _: crate::model::HarnessRequest,
        _: Instant,
        _: CancellationToken,
        _: crate::model::OutputSink,
        _: crate::trace::TraceSink,
    ) -> Result<crate::model::TaskOutcome, HarnessError> {
        self.executions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(crate::model::TaskOutcome {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            cost_usd: None,
            structured_output: None,
            collected_artifacts: Vec::new(),
            published_revision: None,
            change_request_url: None,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }
}

#[tokio::test]
async fn transient_blip_in_each_post_execution_call_still_completes_once() {
    use std::sync::atomic::Ordering;
    let store = Arc::new(CommitBlipStore::new());
    let harness = Arc::new(CountingHarness {
        executions: std::sync::atomic::AtomicUsize::new(0),
    });
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    deps.harness = harness.clone();
    deps.config.commit_retry_policy = crate::model::RetryPolicy {
        max_attempts: 5,
        initial_interval: Duration::ZERO,
        max_interval: Duration::ZERO,
        backoff_multiplier: 1.0,
    };
    claimed.task.state_name = crate::ids::StateName::parse("Work").unwrap();
    let (workflow, _) = dsl_exec::parse_workflow(
        "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: Work\nstates:\n  Work:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      workspace: read_only\n      network: disabled\n    next: Done\n  Done:\n    type: succeed\n",
    )
    .unwrap();
    let factory_dsl::StateDef::Task(task_state) = &workflow.states["Work"] else {
        panic!("Work is a task state");
    };

    execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(harness.executions.load(Ordering::SeqCst), 1);
    assert_eq!(store.spend_calls.load(Ordering::SeqCst), 2);
    assert_eq!(store.finish_calls.load(Ordering::SeqCst), 2);
    assert_eq!(store.complete_calls.load(Ordering::SeqCst), 2);
    assert_eq!(store.completed.load(Ordering::SeqCst), 1);
}

#[test]
fn step_timeout_clamps_to_remaining_budgets() {
    let now = Utc::now();
    let mut claimed = test_claimed_task(now);
    // 900s configured, 60s wall remaining, 3600s active remaining.
    claimed.run.wall_clock_deadline_at = now + ChronoDuration::seconds(60);
    claimed.run.limits = crate::model::RunLimits::new(
        50,
        10,
        3,
        crate::model::CostUsd::from_usd_whole(25),
        3600,
        172_800,
    )
    .unwrap();
    claimed.run.active_seconds = 0;
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_mins(15), now),
        Duration::from_mins(1)
    );
    // Active-seconds remaining (10s) is tighter than wall (60s).
    claimed.run.active_seconds = 3590;
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_mins(15), now),
        Duration::from_secs(10)
    );
    // Configured wins when budgets are ample.
    claimed.run.active_seconds = 0;
    claimed.run.wall_clock_deadline_at = now + ChronoDuration::hours(4);
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_mins(15), now),
        Duration::from_mins(15)
    );
    // Past the wall deadline clamps to zero.
    claimed.run.wall_clock_deadline_at = now - ChronoDuration::seconds(1);
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_mins(15), now),
        Duration::ZERO
    );
    // Active budget exhausted clamps to zero.
    claimed.run.wall_clock_deadline_at = now + ChronoDuration::hours(4);
    claimed.run.active_seconds = 3600;
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_mins(15), now),
        Duration::ZERO
    );
}

struct FailingHarness {
    make_error: Box<dyn Fn() -> HarnessError + Send + Sync>,
}

#[async_trait]
impl HarnessRunner for FailingHarness {
    async fn execute(
        &self,
        _: crate::model::HarnessRequest,
        _: Instant,
        _: CancellationToken,
        _: crate::model::OutputSink,
        _: crate::trace::TraceSink,
    ) -> Result<crate::model::TaskOutcome, HarnessError> {
        Err((self.make_error)())
    }
}

#[derive(Default)]
struct OutcomeRecordingStore {
    retries: Mutex<Vec<String>>,
    failures: Mutex<Vec<(TaskStatus, String)>>,
}

impl StubRunQueryStore for OutcomeRecordingStore {}

#[async_trait]
impl StubRunWorkerStore for OutcomeRecordingStore {
    async fn renew_lease(
        &self,
        _: &crate::ports::LeaseFence,
        _: Duration,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        fence: &crate::ports::LeaseFence,
        external_id: &ExternalExecutionId,
        _kind: crate::model::AttemptKind,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id: fence.task_id,
            attempt_number: 1,
            retry_attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        _: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        self.retries.lock().unwrap().push(retry.error_code);
        Ok(())
    }

    async fn fail_task_fenced(
        &self,
        failure: crate::ports::FailTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        self.failures
            .lock()
            .unwrap()
            .push((failure.task_status, failure.error_code));
        Ok(())
    }
}

#[tokio::test]
async fn post_spawn_retryable_launch_failure_marks_requires_reconciliation_outcome_unknown() {
    let store = Arc::new(OutcomeRecordingStore::default());
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    deps.harness = Arc::new(FailingHarness {
        make_error: Box::new(|| {
            HarnessError::launch_failed(
                "publish token mint failed after command ran".to_owned(),
                true,
            )
            .with_side_effect_started()
        }),
    });
    claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
    let (workflow, _) = dsl_exec::parse_workflow(
        "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: T\nstates:\n  T:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      workspace: writable_worktree\n      network: disabled\n    end: true\n",
    )
    .unwrap();
    let factory_dsl::StateDef::Task(task_state) = &workflow.states["T"] else {
        panic!("T is a task state");
    };

    execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert!(store.retries.lock().unwrap().is_empty());
    assert_eq!(
        *store.failures.lock().unwrap(),
        [(TaskStatus::OutcomeUnknown, "HarnessError".to_owned())]
    );
}

#[tokio::test]
async fn pre_push_cancel_and_timeout_requeue_or_retry_requires_reconciliation() {
    let (workflow, _) = dsl_exec::parse_workflow(
        "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: T\nstates:\n  T:\n    type: task\n    action:\n      kind: git_publish\n    end: true\n",
    )
    .unwrap();
    let factory_dsl::StateDef::Task(task_state) = &workflow.states["T"] else {
        panic!("T is a task state");
    };

    // Shutdown cancel before side effects started -> requeued for immediate reclaim.
    let store = Arc::new(OutcomeRecordingStore::default());
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
    deps.harness = Arc::new(FailingHarness {
        make_error: Box::new(|| HarnessError::new(HarnessErrorKind::Cancelled)),
    });
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    execute_dsl_task_state(&deps, &claimed, &workflow, task_state, shutdown)
        .await
        .unwrap();
    assert_eq!(*store.retries.lock().unwrap(), ["WorkerShutdown"]);
    assert!(store.failures.lock().unwrap().is_empty());

    // Shutdown cancel after side effects started -> OutcomeUnknown.
    let store = Arc::new(OutcomeRecordingStore::default());
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
    deps.harness = Arc::new(FailingHarness {
        make_error: Box::new(|| {
            HarnessError::new(HarnessErrorKind::Cancelled).with_side_effect_started()
        }),
    });
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    execute_dsl_task_state(&deps, &claimed, &workflow, task_state, shutdown)
        .await
        .unwrap();
    assert!(store.retries.lock().unwrap().is_empty());
    assert_eq!(
        *store.failures.lock().unwrap(),
        [(TaskStatus::OutcomeUnknown, "WorkerShutdown".to_owned())]
    );

    // Timeout before side effects started -> retried.
    let store = Arc::new(OutcomeRecordingStore::default());
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
    deps.harness = Arc::new(FailingHarness {
        make_error: Box::new(|| HarnessError::new(HarnessErrorKind::Timeout)),
    });
    execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(*store.retries.lock().unwrap(), ["HarnessError"]);
    assert!(store.failures.lock().unwrap().is_empty());

    // Timeout after side effects started -> OutcomeUnknown.
    let store = Arc::new(OutcomeRecordingStore::default());
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    claimed.task.idempotency_policy = crate::model::IdempotencyPolicy::RequiresReconciliation;
    deps.harness = Arc::new(FailingHarness {
        make_error: Box::new(|| {
            HarnessError::new(HarnessErrorKind::Timeout).with_side_effect_started()
        }),
    });
    execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(store.retries.lock().unwrap().is_empty());
    assert_eq!(
        *store.failures.lock().unwrap(),
        [(TaskStatus::OutcomeUnknown, "HarnessError".to_owned())]
    );
}

/// Store whose live-output / trace flushes block until `gate` opens, so a
/// test can prove spend is debited before those flushes complete (#454).
struct GatedFlushStore {
    spend_recorded: Arc<std::sync::atomic::AtomicBool>,
    gate: tokio::sync::watch::Receiver<bool>,
}

impl StubRunQueryStore for GatedFlushStore {}

#[async_trait]
impl RunWorkerStore for GatedFlushStore {
    async fn claim_next_task(
        &self,
        _: &crate::ids::WorkerId,
        _: Duration,
        _: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, RunStoreError> {
        Ok(None)
    }

    async fn fail_task_fenced(
        &self,
        _: crate::ports::FailTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn schedule_retry_fenced(
        &self,
        _: ScheduleRetryTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn sweep_maintenance(
        &self,
        _: DateTime<Utc>,
        _: u32,
    ) -> Result<crate::ports::SweepReport, RunStoreError> {
        Ok(crate::ports::SweepReport::default())
    }

    async fn next_claim_due(&self, _: DateTime<Utc>) -> Result<Option<Duration>, RunStoreError> {
        Ok(None)
    }

    async fn next_maintenance_due(
        &self,
        _: DateTime<Utc>,
    ) -> Result<Option<Duration>, RunStoreError> {
        Ok(None)
    }

    async fn renew_lease(
        &self,
        _: &crate::ports::LeaseFence,
        _: Duration,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        fence: &crate::ports::LeaseFence,
        external_id: &ExternalExecutionId,
        _kind: crate::model::AttemptKind,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id: fence.task_id,
            attempt_number: 1,
            retry_attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn append_attempt_output(
        &self,
        _: AttemptId,
        _: &crate::ports::LeaseFence,
        _: &[crate::model::OutputChunk],
        _: usize,
    ) -> Result<(), RunStoreError> {
        let mut gate = self.gate.clone();
        while !*gate.borrow() {
            gate.changed().await.ok();
        }
        Ok(())
    }

    async fn append_trace_spans(
        &self,
        _: AttemptId,
        _: &[crate::trace::SpanRecord],
    ) -> Result<(), RunStoreError> {
        let mut gate = self.gate.clone();
        while !*gate.borrow() {
            gate.changed().await.ok();
        }
        Ok(())
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        self.spend_recorded
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        _: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn complete_task_fenced(
        &self,
        _: CompleteTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }
}

struct EmittingHarness;

#[async_trait]
impl HarnessRunner for EmittingHarness {
    async fn execute(
        &self,
        _: crate::model::HarnessRequest,
        _: Instant,
        _: CancellationToken,
        live: crate::model::OutputSink,
        trace: crate::trace::TraceSink,
    ) -> Result<crate::model::TaskOutcome, HarnessError> {
        live.emit(crate::model::OutputChunk {
            stream: crate::model::ProcessStream::Stdout,
            content: "hello".to_owned(),
        });
        trace.emit(crate::trace::SpanRecord {
            id: uuid::Uuid::new_v4(),
            started_at: Utc::now(),
            duration_ms: 1,
            status: crate::trace::SpanStatus::Ok,
            error: None,
            detail: crate::trace::SpanDetail::Git(crate::trace::GitCall {
                operation: crate::trace::GitOperation::Push,
            }),
        });
        Ok(crate::model::TaskOutcome {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            cost_usd: Some(CostUsd::try_from_micros(250_000).unwrap()),
            structured_output: None,
            collected_artifacts: Vec::new(),
            published_revision: None,
            change_request_url: None,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }
}

#[tokio::test]
async fn spend_is_recorded_before_live_and_trace_flush_complete() {
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let store = Arc::new(GatedFlushStore {
        spend_recorded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        gate: gate_rx,
    });
    let (mut deps, mut claimed, _) = test_deps(store.clone(), None);
    deps.harness = Arc::new(EmittingHarness);
    claimed.task.state_name = crate::ids::StateName::parse("Work").unwrap();
    let (workflow, _) = dsl_exec::parse_workflow(
        "version: \"1\"\nname: t\ndefault_max_output_bytes: 1024\nstart_at: Work\nstates:\n  Work:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      workspace: read_only\n      network: disabled\n    next: Done\n  Done:\n    type: succeed\n",
    )
    .unwrap();
    let factory_dsl::StateDef::Task(task_state) = &workflow.states["Work"] else {
        panic!("Work is a task state");
    };

    let mut fut = Box::pin(execute_dsl_task_state(
        &deps,
        &claimed,
        &workflow,
        task_state,
        CancellationToken::new(),
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        tokio::select! {
            res = &mut fut => {
                res.unwrap();
                break;
            }
            () = tokio::time::sleep(Duration::from_millis(10)) => {
                if store.spend_recorded.load(std::sync::atomic::Ordering::SeqCst) {
                    gate_tx.send(true).unwrap();
                } else if tokio::time::Instant::now() > deadline {
                    panic!("spend was not recorded before the flushes completed");
                }
            }
        }
    }
    assert!(
        store
            .spend_recorded
            .load(std::sync::atomic::Ordering::SeqCst)
    );
}
