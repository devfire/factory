#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use factory_core::error::{HarnessError, HarnessErrorKind, StoreError};
use factory_core::ids::{IdempotencyKey, WorkerId};
use factory_core::model::{
    ApprovalDecision, ApprovalStatus, CostUsd, CreateRunRequest, HarnessCommand, HarnessRequest,
    RetryPolicy, RunLimits, RunStatus, RunWorkflowSource, TaskOutcome, TaskStatus,
};
use factory_core::ports::{ArtifactStore, Clock, HarnessRunner, RunStore};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;

/// Seeded legacy-tenant auth: inserts the user row the actor FKs require.
async fn test_auth(store: &PgStore) -> factory_core::identity::AuthContext {
    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(user_id)
        .execute(store.pool())
        .await
        .unwrap();
    factory_core::identity::AuthContext {
        user_id,
        tenant_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
        tenant_slug: "legacy".to_owned(),
        role: factory_core::identity::TenantRole::Owner,
        login: "alice".to_owned(),
    }
}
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
    Budgeted {
        cost_usd: CostUsd,
        advance_secs: i64,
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
        let mut cost_usd = CostUsd::try_from_micros(100_000).unwrap();
        let exit_code = match &self.mode {
            StubMode::Succeed => 0,
            StubMode::FailOnceTimeout(failed) => {
                if !failed.swap(true, Ordering::SeqCst) {
                    return Err(HarnessError::new(HarnessErrorKind::Timeout)
                        .with_observed_cost(Some(CostUsd::try_from_micros(40_000).unwrap())));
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
            StubMode::Budgeted {
                cost_usd: c,
                advance_secs,
                clock_cell,
            } => {
                cost_usd = *c;
                if *advance_secs > 0 {
                    *clock_cell.lock().unwrap() += ChronoDuration::seconds(*advance_secs);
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
            cost_usd: Some(cost_usd),
            structured_output: None,
            collected_artifacts,
            change_request_url: None,
            published_revision: req.publish_revision_ref.map(|revision_ref| {
                factory_core::model::PublishedRevision {
                    revision_ref,
                    commit: factory_core::ids::CommitSha::parse(&"d".repeat(40)).unwrap(),
                }
            }),
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }
}

fn base_req(workflow_name: &str, workflow_yaml: &str) -> CreateRunRequest {
    CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: workflow_name.to_owned(),
            workflow_yaml: workflow_yaml.to_owned(),
        },
        repo_url: "/tmp/repo".to_owned(),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Add a health endpoint".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn walking_skeleton_reject_loop_and_approve_succeeds(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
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
            &auth,
            &IdempotencyKey::parse("run-req-1").unwrap(),
            &base_req(
                "walking-skeleton",
                include_str!("../../../examples/walking-skeleton.yaml"),
            ),
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // DraftPlan -> pauses at WaitForApproval
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert!(matches!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::WaitingApproval { .. }
    ));
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    // Reject with feedback -> re-runs DraftPlan with feedback
    let rejected = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("reject-1").unwrap(),
            run.id,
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
            &auth,
            &IdempotencyKey::parse("approve-1").unwrap(),
            run.id,
            &ApprovalDecision::Approve { comment: None },
            clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status, ApprovalStatus::Approved);

    for _ in 0..3 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }

    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::Succeeded
    );
    let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
    assert!(events.iter().any(|e| e.event_type == "ApprovalRejected"));
    assert!(events.iter().any(|e| e.event_type == "ApprovalGranted"));
    assert!(events.iter().any(|e| e.event_type == "RunCompleted"));
}

#[sqlx::test(migrations = "./migrations")]
async fn transient_timeout_retries_and_sweep_promotes(pool: PgPool) {
    let policy = RetryPolicy::default();
    assert!(policy.backoff_with_unit_jitter(10, 1.0) <= policy.max_interval);

    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let (clock, clock_cell) = MovableClock::at(t0);
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-retry").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(StubHarness::new(StubMode::FailOnceTimeout(
            AtomicBool::new(false),
        ))),
        clock,
    );

    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("retry-run").unwrap(),
            &base_req("w", include_str!("../../../examples/walking-skeleton.yaml")),
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert_eq!(
        store.list_tasks(&auth, run.id).await.unwrap()[0].status,
        TaskStatus::RetryScheduled
    );

    *clock_cell.lock().unwrap() = t0 + ChronoDuration::seconds(120);
    assert_eq!(worker.sweep_once().await.unwrap().promoted_retries, 1);
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert!(matches!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::WaitingApproval { .. }
    ));
    // The timed-out attempt's proxy-observed spend ($0.04) was debited to
    // the run, not lost: $0.04 + $0.10 successful attempt = $0.14.
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().cost_usd,
        CostUsd::try_from_micros(140_000).unwrap()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn custom_dsl_pass_choice_catch_and_succeed(pool: PgPool) {
    let yaml = r#"
version: "1"
name: custom-routing
default_max_output_bytes: 4194304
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
    let auth = test_auth(&store).await;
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
            &auth,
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
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::Succeeded
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn fenced_completion_retry_produces_single_artifact_per_path(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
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
            &auth,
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
    assert!(
        store
            .list_artifacts(&auth, run.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Reclaimed retry completes atomically with exactly one artifact per
    // logical path: the collected plan.md plus the offloaded omp stdout
    // transcript (logs/<state>-<task>-stdout.jsonl, see prepare_task_output).
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    let artifacts = store.list_artifacts(&auth, run.id).await.unwrap();
    assert_eq!(artifacts.len(), 2);
    let mut paths: Vec<String> = artifacts.iter().map(|a| a.logical_path.as_str()).collect();
    paths.sort_unstable();
    paths.dedup();
    assert_eq!(
        paths.len(),
        artifacts.len(),
        "duplicate artifact path: {paths:?}"
    );
    let plan = artifacts
        .iter()
        .find(|a| a.logical_path.as_str() == "plan.md")
        .expect("plan.md artifact present");
    let approval = store
        .get_latest_approval(&auth, run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approval.binding.plan_artifact_id, plan.id);
    assert_eq!(approval.binding.plan_sha256, plan.sha256);
}

#[sqlx::test(migrations = "./migrations")]
async fn budgets_enforce_cost_invocations_repairs_and_active_seconds(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap();
    let (clock, clock_cell) = MovableClock::at(t0);
    let two_step = r#"
version: "1"
name: two-step
default_max_output_bytes: 4194304
start_at: S1
states:
  S1:
    type: task
    action: { kind: omp_yolo, model: "anthropic/claude-sonnet-4-5", prompt: "s1", workspace: read_only, network: enabled }
    next: S2
  S2:
    type: task
    action: { kind: omp_yolo, model: "anthropic/claude-sonnet-4-5", prompt: "s2", workspace: read_only, network: enabled }
    end: true
"#;
    let assert_budget_failed = |status: RunStatus, needle: &str| {
        let RunStatus::Failed {
            error_code,
            message,
        } = status
        else {
            panic!("expected BudgetExceeded, got {status:?}");
        };
        assert_eq!(error_code, "BudgetExceeded");
        assert!(
            message.contains(needle),
            "expected `{needle}` in `{message}`"
        );
    };

    // 1. max_cost_usd hard abort
    let harness = Arc::new(StubHarness::new(StubMode::Budgeted {
        cost_usd: CostUsd::try_from_micros(600_000).unwrap(),
        advance_secs: 0,
        clock_cell: clock_cell.clone(),
    }));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-budget").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        clock.clone(),
    );
    let mut req = base_req("two-step", two_step);
    req.limits = RunLimits::builder()
        .max_cost_usd(CostUsd::try_from_micros(500_000).unwrap())
        .build()
        .unwrap();
    let r_cost = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("b-cost").unwrap(),
            &req,
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert_budget_failed(
        store.get_run(&auth, r_cost.id).await.unwrap().status,
        "max_cost_usd",
    );
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    // 2. max_agent_invocations cap at attempt start
    let harness = Arc::new(StubHarness::new(StubMode::Budgeted {
        cost_usd: CostUsd::try_from_micros(50_000).unwrap(),
        advance_secs: 0,
        clock_cell: clock_cell.clone(),
    }));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-budget").unwrap()),
        store.clone(),
        store.clone(),
        harness.clone(),
        clock.clone(),
    );
    let mut req = base_req("two-step", two_step);
    req.limits = RunLimits::builder()
        .max_agent_invocations(1)
        .build()
        .unwrap();
    let r_inv = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("b-inv").unwrap(),
            &req,
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert_eq!(harness.seen_prompts.lock().unwrap().len(), 1);
    assert_budget_failed(
        store.get_run(&auth, r_inv.id).await.unwrap().status,
        "max_agent_invocations",
    );
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    // 3. max_repair_iterations cap on per-state visit_index
    let loop_yaml = r#"
version: "1"
name: repair-loop
default_max_output_bytes: 4194304
start_at: Loop
states:
  Loop:
    type: task
    action: { kind: omp_yolo, model: "anthropic/claude-sonnet-4-5", prompt: "fix", workspace: read_only, network: enabled }
    next: Decide
  Decide:
    type: choice
    choices:
      - condition: { string_equals: { variable: $.done, value: "yes" } }
        next: Done
    default: Loop
  Done:
    type: succeed
"#;
    let mut req = base_req("repair-loop", loop_yaml);
    req.limits = RunLimits::builder()
        .max_repair_iterations(1)
        .build()
        .unwrap();
    let r_rep = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("b-rep").unwrap(),
            &req,
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();
    for _ in 0..4 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    assert_budget_failed(
        store.get_run(&auth, r_rep.id).await.unwrap().status,
        "max_repair_iterations",
    );
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    // 4. max_active_seconds excludes WaitingApproval pause, trips on active work
    let harness = Arc::new(StubHarness::new(StubMode::Budgeted {
        cost_usd: CostUsd::try_from_micros(50_000).unwrap(),
        advance_secs: 40,
        clock_cell: clock_cell.clone(),
    }));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-budget").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        clock.clone(),
    );
    let mut req = base_req(
        "walking-skeleton",
        include_str!("../../../examples/walking-skeleton.yaml"),
    );
    req.limits = RunLimits::builder().max_active_seconds(60).build().unwrap();
    let r_act = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("b-act").unwrap(),
            &req,
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();
    assert!(worker.step_once(CancellationToken::new()).await.unwrap()); // DraftPlan: 40s -> WaitingApproval
    assert!(matches!(
        store.get_run(&auth, r_act.id).await.unwrap().status,
        RunStatus::WaitingApproval { .. }
    ));
    *clock_cell.lock().unwrap() += ChronoDuration::seconds(3600); // WaitingApproval time excluded
    store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("b-act-approve").unwrap(),
            r_act.id,
            &ApprovalDecision::Approve { comment: None },
            clock.now(),
        )
        .await
        .unwrap();
    assert!(worker.step_once(CancellationToken::new()).await.unwrap()); // Implement: +40s = 80s > 60s
    assert_budget_failed(
        store.get_run(&auth, r_act.id).await.unwrap().status,
        "max_active_seconds",
    );
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());
}
