#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::identity::{IdentityStore, TenantRole};
use factory_core::ids::{
    ExternalExecutionId, IdempotencyKey, RelativeArtifactPath, StateName, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, ApprovalStatus, CostUsd, CreateRunRequest, RunLimits,
    RunStatus, RunWorkflowSource, TaskStatus,
};
use factory_core::ports::{
    ArtifactStore, CompleteTaskTransition, FailTaskTransition, LeaseFence, NextRunAction, RunStore,
    ScheduleRetryTransition,
};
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
use std::time::Duration;

#[sqlx::test(migrations = "./migrations")]
async fn pg_concurrent_claim_skip_locked_and_fencing(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let key = IdempotencyKey::parse("pg-run-1").unwrap();
    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        repo_url: "/tmp/repo".to_owned(),
        base_commit_sha: "abc1234".to_owned(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
    };

    // Idempotent create returns identical run on retry and conflicts on changed payload.
    let run_outcome = store
        .create_run_idempotent(&auth, &key, &req, now)
        .await
        .unwrap();
    let run_dup = store
        .create_run_idempotent(&auth, &key, &req, now)
        .await
        .unwrap();
    assert!(matches!(
        run_outcome,
        factory_core::model::IdempotentOutcome::Created(_)
    ));
    assert!(matches!(
        run_dup,
        factory_core::model::IdempotentOutcome::Replayed(_)
    ));
    let run = run_outcome.into_inner();
    assert_eq!(run.id, run_dup.into_inner().id);

    let mut req_diff = req.clone();
    req_diff.prompt = "Different prompt".to_owned();
    let conflict = store
        .create_run_idempotent(&auth, &key, &req_diff, now)
        .await;
    assert!(matches!(
        conflict,
        Err(StoreError::IdempotencyConflict { .. })
    ));

    // Two workers concurrently claim: exactly one wins via FOR UPDATE SKIP LOCKED.
    let w1 = WorkerId::parse("worker-a").unwrap();
    let w2 = WorkerId::parse("worker-b").unwrap();
    let (c1, c2) = tokio::join!(
        store.claim_next_task(&w1, Duration::from_secs(60), now),
        store.claim_next_task(&w2, Duration::from_secs(60), now),
    );
    let claimed = match (c1.unwrap(), c2.unwrap()) {
        (Some(c), None) | (None, Some(c)) => c,
        (Some(_), Some(_)) => panic!("both workers claimed the same task!"),
        (None, None) => panic!("neither worker claimed the ready task!"),
    };
    assert_eq!(claimed.lease_epoch.as_i64(), 1);

    // Record attempt intent + artifact.
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    let attempt = store
        .record_attempt_started(
            claimed.task.id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            &ext_id,
            now,
        )
        .await
        .unwrap();
    assert_eq!(attempt.attempt_number, 1);

    let artifact = store
        .put_artifact(
            &auth,
            run.id,
            claimed.task.id,
            RelativeArtifactPath::parse("plan.md").unwrap(),
            "text/markdown",
            b"# Initial Plan\nStep 1".to_vec(),
            now,
        )
        .await
        .unwrap();
    let fetched = store.get_artifact(&auth, artifact.id).await.unwrap();
    assert_eq!(fetched.sha256, artifact.sha256);

    // Stale lease epoch must be fenced out!
    let stale_err = store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch.next(),
                },
                output_json: serde_json::json!({}),
                output_revision: None,
                artifacts: Vec::new(),
                cost_delta_usd: CostUsd::try_from_micros(100_000).unwrap(),
                active_seconds_delta: 5,
                llm_debits: Vec::new(),
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, StoreError::StaleLease { .. }));

    // Valid fenced commit transitions DraftPlan -> WaitForApproval.
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                output_json: serde_json::json!({ "exit_code": 0 }),
                output_revision: None,
                artifacts: Vec::new(),
                cost_delta_usd: CostUsd::try_from_micros(100_000).unwrap(),
                active_seconds_delta: 5,
                llm_debits: Vec::new(),
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("WaitForApproval").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: artifact.id,
                        plan_sha256: artifact.sha256.clone(),
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Approve plan?".to_owned(),
                    timeout: Duration::from_secs(3600),
                },
            },
            now,
        )
        .await
        .unwrap();

    let waiting = store.get_run(&auth, run.id).await.unwrap();
    assert!(matches!(waiting.status, RunStatus::WaitingApproval { .. }));

    // SoD (phase 3): once another member exists, the creator cannot self-approve.
    let bob_id = store
        .grant_tenant_access("legacy", "github", "999001", TenantRole::Member, now)
        .await
        .unwrap();
    let bob = factory_core::identity::AuthContext {
        user_id: bob_id,
        role: TenantRole::Member,
        login: "bob".to_owned(),
        ..auth.clone()
    };
    let self_err = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("approve-self").unwrap(),
            run.id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(self_err, StoreError::Forbidden { .. }),
        "{self_err:?}"
    );

    // Approve idempotently -> schedules Implement task.
    let approve_key = IdempotencyKey::parse("approve-pg-1").unwrap();
    let approval = store
        .decide_approval_idempotent(
            &bob,
            &approve_key,
            run.id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap();
    assert_eq!(approval.status, ApprovalStatus::Approved);

    let tasks = store.list_tasks(&auth, run.id).await.unwrap();
    assert!(
        tasks
            .iter()
            .any(|t| t.state_name == StateName::parse("Implement").unwrap())
    );

    let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert!(types.contains(&"RunCreated"));
    assert!(types.contains(&"TaskClaimed"));
    assert!(types.contains(&"ArtifactCreated"));
    assert!(types.contains(&"ApprovalRequested"));
    assert!(types.contains(&"ApprovalGranted"));
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_phase2_lease_expiry_outcome_unknown_and_approval_timeout_race(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("p2-run").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                repo_url: "/r".to_owned(),
                base_commit_sha: "abc".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    // 1. SafeToRepeat lease expiry -> reclaimed to Ready, old worker fenced out.
    let w1 = WorkerId::parse("w1").unwrap();
    let w2 = WorkerId::parse("w2").unwrap();
    let c1 = store
        .claim_next_task(&w1, Duration::from_secs(30), t0)
        .await
        .unwrap()
        .unwrap();
    let t1 = t0 + chrono::Duration::seconds(31);
    assert_eq!(
        store
            .sweep_maintenance(t1, 50)
            .await
            .unwrap()
            .reclaimed_ready,
        1
    );

    let stale = store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: c1.task.id,
                    lease_owner: w1,
                    lease_epoch: c1.lease_epoch,
                },
                output_json: serde_json::json!({}),
                output_revision: None,
                artifacts: Vec::new(),
                cost_delta_usd: CostUsd::ZERO,
                active_seconds_delta: 1,
                llm_debits: Vec::new(),
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            t1,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale, StoreError::StaleLease { .. }));

    // 2. Worker 2 claims reclaimed task and transitions to WaitForApproval, then approval-vs-timeout race.
    let c2 = store
        .claim_next_task(&w2, Duration::from_secs(60), t1)
        .await
        .unwrap()
        .unwrap();
    assert!(c2.lease_epoch.as_i64() > c1.lease_epoch.as_i64());
    let art = store
        .put_artifact(
            &auth,
            run.id,
            c2.task.id,
            RelativeArtifactPath::parse("plan.md").unwrap(),
            "text/markdown",
            b"# Plan".to_vec(),
            t1,
        )
        .await
        .unwrap();
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: c2.task.id,
                    lease_owner: w2.clone(),
                    lease_epoch: c2.lease_epoch,
                },
                output_json: serde_json::json!({}),
                output_revision: None,
                artifacts: Vec::new(),
                cost_delta_usd: CostUsd::ZERO,
                active_seconds_delta: 1,
                llm_debits: Vec::new(),
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("WaitForApproval").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: art.id,
                        plan_sha256: art.sha256,
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Approve?".to_owned(),
                    timeout: Duration::from_secs(60),
                },
            },
            t1,
        )
        .await
        .unwrap();

    let t_exp = t1 + chrono::Duration::seconds(60);
    let approve_key = IdempotencyKey::parse("race-approve").unwrap();
    let (dec_res, sweep_res) = tokio::join!(
        store.decide_approval_idempotent(
            &auth,
            &approve_key,
            run.id,
            &ApprovalDecision::Approve { comment: None },
            t_exp
        ),
        store.sweep_maintenance(t_exp, 50),
    );
    assert!(dec_res.is_err(), "expired approval must not succeed");
    assert_eq!(sweep_res.unwrap().expired_approvals, 1);
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::TimedOut
    );

    // 3. RequiresReconciliation (Publish) lease expiry -> OutcomeUnknown (never auto-retried).
    let run2 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("p2-pub").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                repo_url: "/r".to_owned(),
                base_commit_sha: "abc".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
            },
            t1,
        )
        .await
        .unwrap()
        .into_inner();
    let d = store
        .claim_next_task(&w2, Duration::from_secs(60), t1)
        .await
        .unwrap()
        .unwrap();
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run2.id,
                    task_id: d.task.id,
                    lease_owner: w2.clone(),
                    lease_epoch: d.lease_epoch,
                },
                output_json: serde_json::json!({}),
                output_revision: None,
                artifacts: Vec::new(),
                cost_delta_usd: CostUsd::ZERO,
                active_seconds_delta: 1,
                llm_debits: Vec::new(),
                next: NextRunAction::ScheduleTask {
                    state_name: StateName::parse("Publish").unwrap(),
                    idempotency_policy:
                        factory_core::model::IdempotencyPolicy::RequiresReconciliation,
                    input_json: serde_json::json!({}),
                    use_output_revision: false,
                },
            },
            t1,
        )
        .await
        .unwrap();
    let _pub_task = store
        .claim_next_task(&w2, Duration::from_secs(30), t1)
        .await
        .unwrap()
        .unwrap();
    let report = store
        .sweep_maintenance(t1 + chrono::Duration::seconds(31), 50)
        .await
        .unwrap();
    assert_eq!(report.marked_outcome_unknown, 1);
    assert!(
        matches!(store.get_run(&auth,run2.id).await.unwrap().status, RunStatus::Failed { ref error_code, .. } if error_code == "OutcomeUnknown")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_stale_attempt_finish_cannot_overwrite_and_artifact_run_mismatch_rejected(pool: PgPool) {
    let pool_clone = pool.clone();
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("fence-run").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                repo_url: "/r".to_owned(),
                base_commit_sha: "abc".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let w1 = WorkerId::parse("w1").unwrap();
    let claimed = store
        .claim_next_task(&w1, Duration::from_secs(30), t0)
        .await
        .unwrap()
        .unwrap();
    let attempt = store
        .record_attempt_started(
            claimed.task.id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            &ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1),
            t0,
        )
        .await
        .unwrap();

    // Lease expires and is reclaimed: attempt flips to `lease_expired`.
    store
        .sweep_maintenance(t0 + chrono::Duration::seconds(31), 50)
        .await
        .unwrap();

    // The stale worker finishing now must be fenced out and must not
    // overwrite the recorded `lease_expired` outcome.
    let stale = store
        .record_attempt_finished(
            attempt.id,
            claimed.task.id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            factory_core::model::AttemptStatus::Completed,
            Some(0),
            None,
            None,
            None,
            t0,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale, StoreError::StaleLease { .. }));
    let status: String = sqlx::query_scalar("SELECT status FROM task_attempts WHERE id = $1")
        .bind(attempt.id.as_uuid())
        .fetch_one(&pool_clone)
        .await
        .unwrap();
    assert_eq!(status, "lease_expired");

    // Artifacts cannot be attached under a run that does not own the task.
    let other = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("fence-run-2").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                repo_url: "/r".to_owned(),
                base_commit_sha: "abc".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let mismatched = store
        .put_artifact(
            &auth,
            other.id,
            claimed.task.id,
            RelativeArtifactPath::parse("x.md").unwrap(),
            "text/markdown",
            b"x".to_vec(),
            t0,
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatched, StoreError::InvalidTransition { .. }));
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_event_seq_is_per_run_and_dense_under_concurrent_writers(pool: PgPool) {
    let store = std::sync::Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let mk_req = || CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "w".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        repo_url: "/r".to_owned(),
        base_commit_sha: "abc".to_owned(),
        prompt: "p".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
    };
    let run1 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("seq-run-1").unwrap(),
            &mk_req(),
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    // Claim run1's task before run2 exists (claim is global, not per-run).
    let claimed = store
        .claim_next_task(&WorkerId::parse("w1").unwrap(), Duration::from_secs(60), t0)
        .await
        .unwrap()
        .unwrap();
    let run2 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("seq-run-2").unwrap(),
            &mk_req(),
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    // Seq is per-run: both runs start at 1 (a global sequence gave 2 here).
    for run in [&run1, &run2] {
        let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
        assert_eq!(events.first().map(|e| e.seq), Some(1));
    }

    // Concurrent writers for one run get dense, commit-ordered seqs: no
    // duplicates, no gaps an after_seq poller could skip over.
    assert_eq!(claimed.task.run_id, run1.id);
    let mut handles = Vec::new();
    for i in 0..8 {
        let store = std::sync::Arc::clone(&store);
        let auth = auth.clone();
        handles.push(tokio::spawn(async move {
            store
                .put_artifact(
                    &auth,
                    run1.id,
                    claimed.task.id,
                    RelativeArtifactPath::parse(&format!("a{i}.md")).unwrap(),
                    "text/markdown",
                    b"x".to_vec(),
                    t0,
                )
                .await
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let events = store.list_events(&auth, run1.id, 0, 100).await.unwrap();
    let seqs: Vec<i64> = events.iter().map(|e| e.seq).collect();
    // RunCreated + TaskClaimed + 8 ArtifactCreated, densely 1..=10.
    assert_eq!(seqs, (1..=10).collect::<Vec<_>>());
    // A poller resuming from the middle sees exactly the remainder.
    let rest = store.list_events(&auth, run1.id, 5, 100).await.unwrap();
    assert_eq!(
        rest.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (6..=10).collect::<Vec<_>>()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_retry_and_outcome_unknown_debit_without_transition_and_keys_prune(pool: PgPool) {
    let pool_clone = pool.clone();
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let mk_req = || CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "w".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        repo_url: "/r".to_owned(),
        base_commit_sha: "abc".to_owned(),
        prompt: "p".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
    };
    let cost = CostUsd::try_from_micros(100_000).unwrap();
    let w1 = WorkerId::parse("w1").unwrap();

    // Retry debit: cost/active charged, transitions_count untouched.
    let run1 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("debit-run-1").unwrap(),
            &mk_req(),
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let c1 = store
        .claim_next_task(&w1, Duration::from_secs(60), t0)
        .await
        .unwrap()
        .unwrap();
    store
        .schedule_retry_fenced(
            ScheduleRetryTransition {
                fence: LeaseFence {
                    run_id: run1.id,
                    task_id: c1.task.id,
                    lease_owner: w1.clone(),
                    lease_epoch: c1.lease_epoch,
                },
                next_run_at: t0 + chrono::Duration::seconds(60),
                error_code: "HarnessError".to_owned(),
                message: "boom".to_owned(),
                cost_delta_usd: cost,
                active_seconds_delta: 5,
                llm_debits: Vec::new(),
            },
            t0,
        )
        .await
        .unwrap();
    let after_retry = store.get_run(&auth, run1.id).await.unwrap();
    assert_eq!(after_retry.transitions_count, 0);
    assert_eq!(after_retry.active_seconds, 5);
    assert_eq!(after_retry.cost_usd, cost);

    // OutcomeUnknown (shutdown reconciliation): run is NOT failed.
    let run2 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("debit-run-2").unwrap(),
            &mk_req(),
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let c2 = store
        .claim_next_task(&w1, Duration::from_secs(60), t0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c2.task.run_id, run2.id);
    store
        .fail_task_fenced(
            FailTaskTransition {
                fence: LeaseFence {
                    run_id: run2.id,
                    task_id: c2.task.id,
                    lease_owner: w1.clone(),
                    lease_epoch: c2.lease_epoch,
                },
                task_status: TaskStatus::OutcomeUnknown,
                error_code: "WorkerShutdown".to_owned(),
                message: "shut down mid-task".to_owned(),
                cost_delta_usd: cost,
                active_seconds_delta: 7,
                llm_debits: Vec::new(),
            },
            t0,
        )
        .await
        .unwrap();
    let after_ou = store.get_run(&auth, run2.id).await.unwrap();
    assert!(!matches!(after_ou.status, RunStatus::Failed { .. }));
    assert_eq!(after_ou.transitions_count, 0);
    assert_eq!(after_ou.active_seconds, 7);
    let tasks2 = store.list_tasks(&auth, run2.id).await.unwrap();
    assert!(
        tasks2
            .iter()
            .any(|t| t.status == TaskStatus::OutcomeUnknown)
    );

    // Pruning: both completed keys + one abandoned in_progress key go at +31d.
    sqlx::query(
        "INSERT INTO idempotency_keys (scope, key, request_fingerprint, state, created_at) \
         VALUES ('create_run:alice', 'abandoned-1', 'fp', 'in_progress', $1)",
    )
    .bind(t0)
    .execute(&pool_clone)
    .await
    .unwrap();
    let report = store
        .sweep_maintenance(t0 + chrono::Duration::days(31), 500)
        .await
        .unwrap();
    assert_eq!(report.pruned_idempotency_keys, 3);

    // A pruned key no longer replays: same request creates a fresh run.
    let again = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("debit-run-1").unwrap(),
            &mk_req(),
            t0 + chrono::Duration::days(31),
        )
        .await
        .unwrap();
    assert!(matches!(
        again,
        factory_core::model::IdempotentOutcome::Created(_)
    ));
    assert_ne!(again.into_inner().id, run1.id);
}
