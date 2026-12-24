use super::*;
use crate::ids::{AttemptId, LeaseEpoch, TaskId};
use crate::model::TaskAttempt;
use crate::model::{NetworkAccess, OutputByteLimit, WorkspaceMode};
use crate::ports::{HarnessRunner, SkillStore};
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
    snapshot: Vec<SkillSnapshotEntry>,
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
        Ok(self.snapshot.clone())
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

fn test_deps(
    store: Arc<RecordingStore>,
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
        snapshot: vec![snapshot_entry("alpha"), snapshot_entry("beta")],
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
        snapshot: vec![snapshot_entry("alpha")],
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
        snapshot: vec![snapshot_entry("alpha"), snapshot_entry("beta")],
    });
    let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
    let mut req = omp_request(None);
    let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
    assert!(err.is_none());
    assert_eq!(req.skills.len(), 2);
    assert_eq!(store.recorded.lock().unwrap()[0].len(), 2);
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
