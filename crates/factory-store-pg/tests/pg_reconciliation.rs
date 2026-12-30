#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{
    ExternalExecutionId, IdempotencyKey, RelativeArtifactPath, StateName, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, AttemptKind, CostUsd, CreateRunRequest, RunLimits,
    RunStatus, RunWorkflowSource, TaskStatus,
};
use factory_core::ports::{
    CompleteTaskTransition, FailTaskTransition, LeaseFence, NextRunAction, PutArtifactRequest,
    RunControlStore, RunQueryStore, RunWorkerStore, ScheduleRetryTransition,
};
use factory_store_pg::PgStore;

mod common;

use common::{expire_leases, test_auth};
use sqlx::PgPool;
use std::time::Duration;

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
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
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
    expire_leases(&store).await;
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
                active_seconds_delta: 1,
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            t1,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale, RunStoreError::StaleLease { .. }));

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
            PutArtifactRequest {
                run_id: run.id,
                task_id: c2.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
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
                active_seconds_delta: 1,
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
                    use_output_revision: false,
                },
            },
            t1,
        )
        .await
        .unwrap();

    let t_exp = t1 + chrono::Duration::seconds(60);
    let approve_key = IdempotencyKey::parse("race-approve").unwrap();
    let gate = store.get_latest_approval(&auth, run.id).await.unwrap();
    let approval_id = gate.unwrap().id;
    let (dec_res, sweep_res) = tokio::join!(
        store.decide_approval_idempotent(
            &auth,
            &approve_key,
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            t_exp
        ),
        store.sweep_maintenance(t_exp, 50),
    );
    // At t_exp the gate is already expired (`expires_at <= now`), so the
    // decision must fail in either order — and with the exact expired
    // error, not just any error (deadlock/connection errors would also
    // satisfy a bare `is_err`).
    let dec_err = dec_res.unwrap_err();
    assert!(
        matches!(&dec_err, RunStoreError::InvalidTransition { reason } if reason.contains("has expired")),
        "expected expired-approval InvalidTransition, got {dec_err:?}"
    );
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
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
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
                active_seconds_delta: 1,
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
    expire_leases(&store).await;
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
        target: factory_core::model::RunTarget::Url("/r".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc0000000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "p".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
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
    let attempt = store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: c1.run.id,
                task_id: c1.task.id,
                lease_owner: w1.clone(),
                lease_epoch: c1.lease_epoch,
            },
            &ExternalExecutionId::fresh(),
            AttemptKind::Agent,
            t0,
        )
        .await
        .unwrap();
    store
        .record_attempt_spend(attempt.id, cost, &[], t0)
        .await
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
                message: "boom".to_owned().into(),
                artifacts: Vec::new(),
                active_seconds_delta: 5,
            },
            t0,
        )
        .await
        .unwrap();
    let after_retry = store.get_run(&auth, run1.id).await.unwrap();
    assert_eq!(after_retry.transitions_count, 0);
    assert_eq!(after_retry.active_seconds, 5);
    assert_eq!(after_retry.cost_usd, cost);

    // OutcomeUnknown (shutdown mid-publish): the run fails for an operator.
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
    let attempt = store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: c2.run.id,
                task_id: c2.task.id,
                lease_owner: w1.clone(),
                lease_epoch: c2.lease_epoch,
            },
            &ExternalExecutionId::fresh(),
            AttemptKind::Agent,
            t0,
        )
        .await
        .unwrap();
    store
        .record_attempt_spend(attempt.id, cost, &[], t0)
        .await
        .unwrap();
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
                message: "shut down mid-task".to_owned().into(),
                artifacts: Vec::new(),
                active_seconds_delta: 7,
            },
            t0,
        )
        .await
        .unwrap();
    let after_ou = store.get_run(&auth, run2.id).await.unwrap();
    assert!(
        matches!(after_ou.status, RunStatus::Failed { ref error_code, .. } if error_code == "WorkerShutdown")
    );
    assert_eq!(after_ou.transitions_count, 0);
    assert_eq!(after_ou.active_seconds, 7);
    assert_eq!(after_ou.cost_usd, cost);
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

#[sqlx::test(migrations = "./migrations")]
async fn pg_reclaimed_lease_charges_active_time_to_run(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("reclaim-active-run").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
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
    store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: w1.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ExternalExecutionId::fresh(),
            AttemptKind::Agent,
            t0,
        )
        .await
        .unwrap();
    // Pin the attempt window so the charge is deterministic: the claim stamps
    // heartbeat with the database clock, which the fake t0 does not match.
    sqlx::query(
        "UPDATE task_attempts SET started_at = $1 WHERE task_id = $2 AND status = 'running'",
    )
    .bind(t0)
    .bind(claimed.task.id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query("UPDATE workflow_tasks SET last_heartbeat_at = $1 WHERE id = $2")
        .bind(t0 + chrono::Duration::seconds(42))
        .bind(claimed.task.id.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
    expire_leases(&store).await;
    assert_eq!(
        store
            .sweep_maintenance(t0 + chrono::Duration::seconds(31), 50)
            .await
            .unwrap()
            .reclaimed_ready,
        1
    );
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().active_seconds,
        42
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_approval_decision_just_before_expiry_beats_sweep(pool: PgPool) {
    // Companion to the race in `pg_phase2_...`: one second BEFORE the gate
    // expires the decision is still valid, so it must win in either order
    // while the sweep expires nothing.
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("p2-pre-expiry-run").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let w1 = WorkerId::parse("w1").unwrap();
    let c1 = store
        .claim_next_task(&w1, Duration::from_secs(60), t0)
        .await
        .unwrap()
        .unwrap();
    let art = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: c1.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            t0,
        )
        .await
        .unwrap();
    store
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
                active_seconds_delta: 1,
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
                    use_output_revision: false,
                },
            },
            t0,
        )
        .await
        .unwrap();

    let t_pre = t0 + chrono::Duration::seconds(59);
    let approval_id = store
        .get_latest_approval(&auth, run.id)
        .await
        .unwrap()
        .unwrap()
        .id;
    let approve_key = IdempotencyKey::parse("race-pre-approve").unwrap();
    let (dec_res, sweep_res) = tokio::join!(
        store.decide_approval_idempotent(
            &auth,
            &approve_key,
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            t_pre
        ),
        store.sweep_maintenance(t_pre, 50),
    );
    let decided = dec_res.unwrap();
    assert_eq!(
        decided.into_inner().status,
        factory_core::model::ApprovalStatus::Approved
    );
    assert_eq!(sweep_res.unwrap().expired_approvals, 0);
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::Running
    );
}
