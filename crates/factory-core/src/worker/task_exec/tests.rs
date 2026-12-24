use super::*;
use crate::ids::{AttemptId, LeaseEpoch, TaskId};
use crate::model::TaskAttempt;
use crate::model::{NetworkAccess, OutputByteLimit, WorkspaceMode};
use crate::ports::{
    HarnessRunner, RunQueryStore, RunWorkerStore, ScheduleRetryTransition, SkillStore,
};
use crate::skill::ResolvedSkillRef;
use crate::skill::{Skill, SkillId, SkillSnapshotEntry};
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
        _: TaskId,
        _: &crate::ids::WorkerId,
        _: LeaseEpoch,
        skills: &[ResolvedSkillRef],
    ) -> Result<(), StoreError> {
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
    ) -> Result<Skill, StoreError> {
        unimplemented!()
    }
    async fn patch_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: SkillId,
        _: &crate::skill::PatchSkillRequest,
        _: DateTime<Utc>,
    ) -> Result<Skill, StoreError> {
        unimplemented!()
    }
    async fn delete_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: SkillId,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn get_skill(
        &self,
        _: &crate::identity::AuthContext,
        _: SkillId,
    ) -> Result<Skill, StoreError> {
        unimplemented!()
    }
    async fn list_skills(
        &self,
        _: &crate::identity::AuthContext,
        _: u32,
    ) -> Result<Vec<Skill>, StoreError> {
        unimplemented!()
    }
    async fn load_run_skills(
        &self,
        _: uuid::Uuid,
        _: crate::ids::RunId,
    ) -> Result<Vec<SkillSnapshotEntry>, StoreError> {
        self.snapshot.clone().ok_or_else(db_blip)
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
        external_id: ExternalExecutionId::fresh(),
        repo_url: "https://example.com/repo.git".to_owned(),
        repository: None,
        requested_by: "alice".to_owned(),
        work_origin: None,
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
            max_time: Duration::from_secs(60),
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
    let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
    assert!(err.is_none());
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
        .expect("missing skill must fail");
    assert!(err.to_string().contains("nope"), "{err}");
    assert!(matches!(req.skills.as_slice(), []));
    assert!(store.recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn explicit_opt_out_needs_no_skill_store() {
    let store = Arc::new(RecordingStore {
        recorded: Mutex::new(Vec::new()),
    });
    let (deps, claimed, attempt) = test_deps(store, None);
    let mut req = omp_request(Some(Vec::new()));
    let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
    assert!(err.is_none());
    assert!(matches!(req.skills.as_slice(), []));
}

#[tokio::test]
async fn omitted_skills_mount_whole_snapshot() {
    let store = Arc::new(RecordingStore {
        recorded: Mutex::new(Vec::new()),
    });
    let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore {
        snapshot: Some(vec![snapshot_entry("alpha"), snapshot_entry("beta")]),
    });
    let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
    let mut req = omp_request(None);
    let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
    assert!(err.is_none());
    assert_eq!(req.skills.len(), 2);
    assert_eq!(store.recorded.lock().unwrap()[0].len(), 2);
}

fn db_blip() -> StoreError {
    StoreError::Backend {
        message: "db blip".to_owned(),
        source: None,
    }
}

/// Accepts only a scheduled retry: failing the task is not stubbed.
struct BlipStore {
    attempt_start_fails: bool,
    retries: Mutex<Vec<String>>,
}

impl StubRunQueryStore for BlipStore {}

#[async_trait]
impl StubRunWorkerStore for BlipStore {
    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        _: &crate::ids::WorkerId,
        _: LeaseEpoch,
        external_id: &ExternalExecutionId,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        if self.attempt_start_fails {
            return Err(db_blip());
        }
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id,
            attempt_number: 1,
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
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        _: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.retries.lock().unwrap().push(retry.error_code);
        Ok(())
    }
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
            retries: Mutex::new(Vec::new()),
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
        effective_step_timeout(&claimed, Duration::from_secs(900), now),
        Duration::from_secs(60)
    );
    // Active-seconds remaining (10s) is tighter than wall (60s).
    claimed.run.active_seconds = 3590;
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_secs(900), now),
        Duration::from_secs(10)
    );
    // Configured wins when budgets are ample.
    claimed.run.active_seconds = 0;
    claimed.run.wall_clock_deadline_at = now + ChronoDuration::hours(4);
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_secs(900), now),
        Duration::from_secs(900)
    );
    // Past the wall deadline clamps to zero.
    claimed.run.wall_clock_deadline_at = now - ChronoDuration::seconds(1);
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_secs(900), now),
        Duration::ZERO
    );
    // Active budget exhausted clamps to zero.
    claimed.run.wall_clock_deadline_at = now + ChronoDuration::hours(4);
    claimed.run.active_seconds = 3600;
    assert_eq!(
        effective_step_timeout(&claimed, Duration::from_secs(900), now),
        Duration::ZERO
    );
}
