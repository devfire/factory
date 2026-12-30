#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use factory_core::error::RunStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, IdempotencyKey, RunId, WorkerId};
use factory_core::model::{
    ApprovalDecision, ApprovalStatus, CostUsd, RetryPolicy, RunEventKind, RunLimits, RunStatus,
    TaskStatus,
};
use factory_core::ports::{ArtifactStore, Clock, RunControlStore, RunQueryStore};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;

mod common;
mod worker_support;

use common::test_auth;
use worker_support::{MovableClock, StubHarness, StubMode, base_req};

use sqlx::PgPool;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio_util::sync::CancellationToken;

async fn pending_approval(store: &PgStore, auth: &AuthContext, run_id: RunId) -> ApprovalId {
    let status = store.get_run(auth, run_id).await.unwrap().status;
    let RunStatus::WaitingApproval { approval_id } = status else {
        panic!("run must wait for approval, got {status:?}");
    };
    approval_id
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
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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
    let plan_v1 = pending_approval(&store, &auth, run.id).await;
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    // Reject with feedback -> re-runs DraftPlan with feedback
    let rejected = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("reject-1").unwrap(),
            run.id,
            plan_v1,
            &ApprovalDecision::Reject {
                feedback: "Include readiness check too".to_owned(),
            },
            clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.into_inner().status, ApprovalStatus::Rejected);

    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    {
        let prompts = harness.seen_prompts.lock().unwrap();
        assert_eq!(prompts.len(), 2);
        assert!(prompts[1].contains("Include readiness check too"));
    }

    // A reviewer still looking at v1 cannot approve v2 unseen.
    let plan_v2 = pending_approval(&store, &auth, run.id).await;
    let stale = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("approve-stale").unwrap(),
            run.id,
            plan_v1,
            &ApprovalDecision::Approve { comment: None },
            clock.now(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(stale, RunStoreError::InvalidTransition { .. }),
        "{stale:?}"
    );
    assert_eq!(pending_approval(&store, &auth, run.id).await, plan_v2);

    // Approve -> Implement -> Verify -> Publish -> Succeeded
    let approved = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("approve-1").unwrap(),
            run.id,
            plan_v2,
            &ApprovalDecision::Approve { comment: None },
            clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(approved.into_inner().status, ApprovalStatus::Approved);

    for _ in 0..3 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }

    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::Succeeded
    );
    let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == RunEventKind::ApprovalRejected)
    );
    assert!(
        events
            .iter()
            .any(|e| e.event_type == RunEventKind::ApprovalGranted)
    );
    assert!(
        events
            .iter()
            .any(|e| e.event_type == RunEventKind::RunCompleted)
    );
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
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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
    let yaml = include_str!("fixtures/custom-routing.yaml");

    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let (clock, _) = MovableClock::at(Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap());
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-dsl").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(StubHarness::new(StubMode::ExitCode(1))),
        clock.clone(),
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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

    // Seed (Pass) -> Route (Choice) -> RunCheck (Task -> Catch VerificationFailed) -> Recovered (Succeed)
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
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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
    // A stale lease on record_attempt_finished is "no longer ours", not a
    // worker error (#465), so the step completes without error.
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert_eq!(
        store
            .list_artifact_summaries(&auth, run.id)
            .await
            .unwrap()
            .len(),
        0
    );

    // Reclaimed retry completes atomically with exactly one artifact per
    // logical path: the collected plan.md plus the offloaded omp stdout
    // transcript (logs/<state>-<task>-attempt-<n>-stdout.jsonl, see prepare_task_output).
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    let artifacts = store.list_artifact_summaries(&auth, run.id).await.unwrap();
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
    // The attempt that lost its lease is billed alongside the retry.
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().cost_usd,
        CostUsd::try_from_micros(200_000).unwrap()
    );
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
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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
    // #468: the terminal RunCompleted carries the budget reason, not
    // just {"status":"failed"}.
    let cost_events = store.list_events(&auth, r_cost.id, 0, 100).await.unwrap();
    let terminal = cost_events.last().unwrap();
    assert_eq!(terminal.event_type, RunEventKind::RunCompleted);
    assert_eq!(
        terminal
            .payload_json
            .get("error_code")
            .and_then(|v| v.as_str()),
        Some("BudgetExceeded")
    );
    assert!(
        terminal
            .payload_json
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .contains("max_cost_usd"),
        "terminal payload: {}",
        terminal.payload_json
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
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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
        Arc::new(factory_core::events::BroadcastEventBus::default()),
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
    let approval_id = pending_approval(&store, &auth, r_act.id).await;
    *clock_cell.lock().unwrap() += ChronoDuration::seconds(3600); // WaitingApproval time excluded
    store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("b-act-approve").unwrap(),
            r_act.id,
            approval_id,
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

#[sqlx::test(migrations = "./migrations")]
async fn record_attempt_finished_succeeds_after_llm_connection_deleted(pool: PgPool) {
    use factory_core::ids::ExternalExecutionId;
    use factory_core::llm_provider::{LlmProviderKind, LlmProviderStore, NewLlmProviderConnection};
    use factory_core::model::{AttemptKind, AttemptStatus};
    use factory_core::ports::{FinishAttemptRequest, LeaseFence, RunWorkerStore};
    use std::time::Duration;
    use uuid::Uuid;

    let store = PgStore::new(pool.clone());
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    // Create a tenant LLM connection.
    let conn = store
        .insert_connection(
            &auth,
            &NewLlmProviderConnection {
                id: Uuid::new_v4(),
                kind: LlmProviderKind::parse(LlmProviderKind::OPENROUTER).unwrap(),
                display_name: "ephemeral-key".to_owned(),
                key_label: Some("sk-…1234".to_owned()),
                account_label: None,
                config_json: serde_json::json!({}),
                secret_encrypted: Some(vec![1, 2, 3, 4]),
                key_id: Some("k1".to_owned()),
                provider_expires_at: None,
            },
            now,
        )
        .await
        .unwrap();

    // Start a run, claim its first task, and start an attempt.
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("llm-delete-mid-step").unwrap(),
            &base_req(
                "walking-skeleton",
                include_str!("../../../examples/walking-skeleton.yaml"),
            ),
            now,
        )
        .await
        .unwrap()
        .into_inner();
    let worker_id = WorkerId::parse("w-llm-delete").unwrap();
    let claimed = store
        .claim_next_task(&worker_id, Duration::from_secs(60), now)
        .await
        .unwrap()
        .expect("task should be claimed");
    assert_eq!(claimed.run.id, run.id);
    let fence = LeaseFence {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        lease_owner: claimed.lease_owner.clone(),
        lease_epoch: claimed.lease_epoch,
    };
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    let attempt = store
        .record_attempt_started(&fence, &ext_id, AttemptKind::Agent, now)
        .await
        .unwrap();

    // Admin deletes the LLM connection while the step is still running.
    assert!(store.delete_connection(&auth, conn.id, now).await.unwrap());

    // Finishing the attempt with the deleted connection's ID must succeed
    // instead of failing with a foreign key violation (SQLSTATE 23503).
    store
        .record_attempt_finished(
            FinishAttemptRequest {
                attempt_id: attempt.id,
                fence,
                status: AttemptStatus::Completed,
                exit_code: Some(0),
                error_kind: None,
                llm_provider_id: Some(conn.id),
            },
            now,
        )
        .await
        .unwrap();

    let (status, recorded_provider): (String, Option<Uuid>) =
        sqlx::query_as("SELECT status, llm_provider_id FROM task_attempts WHERE id = $1")
            .bind(attempt.id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "completed");
    assert_eq!(recorded_provider, Some(conn.id));
}
