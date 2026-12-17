#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use factory_core::error::{HarnessError, StoreError};
use factory_core::ids::{ExternalExecutionId, IdempotencyKey, WorkerId};
use factory_core::model::{
    ApprovalDecision, ApprovalStatus, CreateRunRequest, ExternalExecutionState, HarnessCommand,
    HarnessRequest, RetryPolicy, RunLimits, RunStatus, TaskOutcome, TaskStatus,
};
use factory_core::ports::{ArtifactStore, Clock, HarnessRunner, RunStore};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

struct MovableClock(Arc<Mutex<DateTime<Utc>>>);
impl MovableClock {
    fn at(ts: DateTime<Utc>) -> (Arc<Self>, Arc<Mutex<DateTime<Utc>>>) {
        let cell = Arc::new(Mutex::new(ts));
        (Arc::new(Self(Arc::clone(&cell))), cell)
    }
}
impl Clock for MovableClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

enum StubMode {
    Succeed,
    FailOnceTimeout(AtomicBool),
    ExitCode(i32),
    ExpireLeaseOnce {
        fired: AtomicBool,
        store: Arc<PgStore>,
        clock_cell: Arc<Mutex<DateTime<Utc>>>,
    },
}

struct StubHarness {
    mode: StubMode,
    seen_prompts: Mutex<Vec<String>>,
}

impl StubHarness {
    fn new(mode: StubMode) -> Self {
        Self {
            mode,
            seen_prompts: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HarnessRunner for StubHarness {
    async fn execute(
        &self,
        req: HarnessRequest,
        _deadline: Instant,
        _cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        if let HarnessCommand::OmpYolo { ref prompt, .. } = req.command {
            self.seen_prompts.lock().unwrap().push(prompt.clone());
        }
        let exit_code = match &self.mode {
            StubMode::Succeed => 0,
            StubMode::FailOnceTimeout(failed) => {
                if !failed.swap(true, Ordering::SeqCst) {
                    return Err(HarnessError::Timeout);
                }
                0
            }
            StubMode::ExitCode(code) => *code,
            StubMode::ExpireLeaseOnce {
                fired,
                store,
                clock_cell,
            } => {
                if !fired.swap(true, Ordering::SeqCst) {
                    let expired_at = {
                        let mut ts = clock_cell.lock().unwrap();
                        *ts += ChronoDuration::seconds(120);
                        *ts
                    };
                    let report = store.sweep_maintenance(expired_at, 50).await.unwrap();
                    assert_eq!(report.reclaimed_ready, 1);
                }
                0
            }
        };
        let collected_artifacts = req
            .expected_output_artifacts
            .into_iter()
            .map(|p| (p, b"# Plan v1\nDo the work".to_vec()))
            .collect();
        Ok(TaskOutcome {
            exit_code,
            stdout: "ok".to_owned(),
            stderr: if exit_code == 0 {
                String::new()
            } else {
                "failed".to_owned()
            },
            cost_usd: Some(0.1),
            structured_output: None,
            collected_artifacts,
            output_revision_ref: req.publish_revision_ref,
            output_commit_sha: Some("deadbeef".to_owned()),
        })
    }

    async fn inspect(
        &self,
        _external_id: &ExternalExecutionId,
    ) -> Result<Option<ExternalExecutionState>, HarnessError> {
        Ok(None)
    }

    async fn cleanup(&self, _external_id: &ExternalExecutionId) -> Result<(), HarnessError> {
        Ok(())
    }

    async fn list_managed(&self) -> Result<Vec<ExternalExecutionState>, HarnessError> {
        Ok(Vec::new())
    }
}

fn base_req(workflow_name: &str, workflow_yaml: &str) -> CreateRunRequest {
    CreateRunRequest {
        workflow_name: workflow_name.to_owned(),
        workflow_yaml: workflow_yaml.to_owned(),
        repo_url: "/tmp/repo".to_owned(),
        base_commit_sha: "abc1234".to_owned(),
        prompt: "Add a health endpoint".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        model: None,
        limits: RunLimits::default(),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn walking_skeleton_reject_loop_and_approve_succeeds(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let harness = Arc::new(StubHarness::new(StubMode::Succeed));
    let (clock, _) = MovableClock::at(Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap());
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("worker-1").unwrap()),
        store.clone(),
        store.clone(),
        harness.clone(),
        clock.clone(),
    );

    let run = store
        .create_run_idempotent(
            "test-principal",
            &IdempotencyKey::parse("run-req-1").unwrap(),
            &base_req("walking-skeleton", include_str!("../../../examples/walking-skeleton.yaml")),
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // DraftPlan -> pauses at WaitForApproval
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert!(matches!(
        store.get_run(run.id).await.unwrap().status,
        RunStatus::WaitingApproval { .. }
    ));
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    // Reject with feedback -> re-runs DraftPlan with feedback
    let rejected = store
        .decide_approval_idempotent(
            &IdempotencyKey::parse("reject-1").unwrap(),
            run.id,
            "igor",
            &ApprovalDecision::Reject {
                feedback: "Include readiness check too".to_owned(),
            },
            clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status, ApprovalStatus::Rejected);

    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    {
        let prompts = harness.seen_prompts.lock().unwrap();
        assert_eq!(prompts.len(), 2);
        assert!(prompts[1].contains("Include readiness check too"));
    }

    // Approve -> Implement -> Verify -> Publish -> Succeeded
    let approved = store
        .decide_approval_idempotent(
            &IdempotencyKey::parse("approve-1").unwrap(),
            run.id,
            "igor",
            &ApprovalDecision::Approve { comment: None },
            clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status, ApprovalStatus::Approved);

    for _ in 0..3 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }

    assert_eq!(store.get_run(run.id).await.unwrap().status, RunStatus::Succeeded);
    let events = store.list_events(run.id, 0, 100).await.unwrap();
    assert!(events.iter().any(|e| e.event_type == "ApprovalRejected"));
    assert!(events.iter().any(|e| e.event_type == "ApprovalGranted"));
    assert!(events.iter().any(|e| e.event_type == "RunCompleted"));
}

#[sqlx::test(migrations = "./migrations")]
async fn transient_timeout_retries_and_sweep_promotes(pool: PgPool) {
    let policy = RetryPolicy::default();
    assert!(policy.backoff_with_unit_jitter(10, 1.0) <= policy.max_interval);

    let store = Arc::new(PgStore::new(pool));
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let (clock, clock_cell) = MovableClock::at(t0);
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-retry").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(StubHarness::new(StubMode::FailOnceTimeout(AtomicBool::new(false)))),
        clock,
    );

    let run = store
        .create_run_idempotent(
            "test-principal",
            &IdempotencyKey::parse("retry-run").unwrap(),
            &base_req("w", include_str!("../../../examples/walking-skeleton.yaml")),
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert_eq!(
        store.list_tasks(run.id).await.unwrap()[0].status,
        TaskStatus::RetryScheduled
    );

    *clock_cell.lock().unwrap() = t0 + ChronoDuration::seconds(120);
    assert_eq!(worker.sweep_once().await.unwrap().promoted_retries, 1);
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert!(matches!(
        store.get_run(run.id).await.unwrap().status,
        RunStatus::WaitingApproval { .. }
    ));
}

#[sqlx::test(migrations = "./migrations")]
async fn custom_dsl_pass_choice_catch_and_succeed(pool: PgPool) {
    let yaml = r#"
version: "1"
name: custom-routing
start_at: Seed
states:
  Seed:
    type: pass
    result:
      mode: fast
    next: Route
  Route:
    type: choice
    choices:
      - condition:
          string_equals:
            variable: $.mode
            value: fast
        next: RunCheck
    default: GiveUp
  RunCheck:
    type: task
    action:
      kind: command
      argv: ["false"]
      workspace: read_only
      network: disabled
    catch:
      - error_equals:
          - NonZeroExitCode
        next: Recovered
    next: GiveUp
  Recovered:
    type: succeed
  GiveUp:
    type: fail
    error_code: UnexpectedBranch
    cause: "should not have reached GiveUp"
"#;

    let store = Arc::new(PgStore::new(pool));
    let (clock, _) = MovableClock::at(Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap());
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-dsl").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(StubHarness::new(StubMode::ExitCode(1))),
        clock.clone(),
    );

    let run = store
        .create_run_idempotent(
            "alice",
            &IdempotencyKey::parse("dsl-custom-1").unwrap(),
            &base_req("custom-routing", yaml),
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // Seed (Pass) -> Route (Choice) -> RunCheck (Task -> Catch NonZeroExitCode) -> Recovered (Succeed)
    for _ in 0..4 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());
    assert_eq!(store.get_run(run.id).await.unwrap().status, RunStatus::Succeeded);
}

#[sqlx::test(migrations = "./migrations")]
async fn fenced_completion_retry_produces_single_artifact_per_path(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let t0 = Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap();
    let (clock, clock_cell) = MovableClock::at(t0);
    let harness = Arc::new(StubHarness::new(StubMode::ExpireLeaseOnce {
        fired: AtomicBool::new(false),
        store: store.clone(),
        clock_cell: clock_cell.clone(),
    }));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-atomic").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        clock.clone(),
    );

    let run = store
        .create_run_idempotent(
            "alice",
            &IdempotencyKey::parse("atomic-art-1").unwrap(),
            &base_req(
                "walking-skeleton",
                include_str!("../../../examples/walking-skeleton.yaml"),
            ),
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    // First attempt loses its lease right before fenced completion: must persist zero artifacts.
    let err = worker
        .step_once(CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::StaleLease { .. }));
    assert!(store.list_artifacts(run.id).await.unwrap().is_empty());

    // Reclaimed retry completes atomically with exactly one plan.md bound to approval.
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    let artifacts = store.list_artifacts(run.id).await.unwrap();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].logical_path.as_str(), "plan.md");
    let approval = store.get_latest_approval(run.id).await.unwrap().unwrap();
    assert_eq!(approval.binding.plan_artifact_id, artifacts[0].id);
    assert_eq!(approval.binding.plan_sha256, artifacts[0].sha256);
}
