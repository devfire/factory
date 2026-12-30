//! Regression test for #334.7: approving a gate whose target is
//! another gate must enter the second gate's waiting state directly.
//! Previously a `Ready` task was inserted and a worker completed it
//! into a second `WaitingApproval` task — two tasks and two visit
//! increments per gate visit, halving the repair-loop budget.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::identity::{IdentityStore, TenantRole};
use factory_core::ids::{
    ExternalExecutionId, IdempotencyKey, RelativeArtifactPath, StateName, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, AttemptKind, CreateRunRequest, RunLimits, RunStatus,
    RunTarget, RunWorkflowSource, TaskStatus,
};
use factory_core::ports::{
    CompleteTaskTransition, LeaseFence, NextRunAction, PutArtifactRequest, RunControlStore,
    RunQueryStore, RunWorkerStore,
};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::time::Duration;

mod common;

use common::test_auth;

const GATE_TO_GATE_YAML: &str = r#"
version: "1"
name: gate-to-gate
start_at: Plan
default_max_output_bytes: 4194304
states:
  Plan:
    type: task
    action:
      kind: command
      argv: []
      workspace: writable_worktree
      network: disabled
      outputs:
        - plan.md
    idempotency: safe_to_repeat
    next: GateOne
  GateOne:
    type: wait_for_approval
    prompt: Approve one?
    plan_artifact: plan.md
    timeout_secs: 3600
    on_approve: GateTwo
    on_reject: Plan
  GateTwo:
    type: wait_for_approval
    prompt: Approve two?
    plan_artifact: plan.md
    timeout_secs: 3600
    on_approve: Done
    on_reject: Plan
  Done:
    type: task
    action:
      kind: command
      argv: []
      workspace: writable_worktree
      network: disabled
    idempotency: safe_to_repeat
    end: true
"#;

#[sqlx::test(migrations = "./migrations")]
async fn gate_to_gate_enters_waiting_state_directly(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "gate-to-gate".to_owned(),
            workflow_yaml: GATE_TO_GATE_YAML.to_owned(),
        },
        target: RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("gate-to-gate-run").unwrap(),
            &req,
            now,
        )
        .await
        .unwrap()
        .into_inner();

    let claimed = store
        .claim_next_task(
            &WorkerId::parse("worker-a").unwrap(),
            Duration::from_secs(60),
            now,
        )
        .await
        .unwrap()
        .expect("the run's first task must be claimable");
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ext_id,
            AttemptKind::Agent,
            now,
        )
        .await
        .unwrap();
    let artifact = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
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
                active_seconds_delta: 5,
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("GateOne").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: artifact.id,
                        plan_sha256: artifact.sha256.clone(),
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Approve one?".to_owned(),
                    timeout: Duration::from_secs(3600),
                    use_output_revision: false,
                },
            },
            now,
        )
        .await
        .unwrap();

    let waiting = store.get_run(&auth, run.id).await.unwrap();
    let RunStatus::WaitingApproval { approval_id } = waiting.status else {
        panic!("run must wait for approval, got {:?}", waiting.status);
    };

    // SoD: the creator cannot self-approve once another member exists.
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
    store
        .decide_approval_idempotent(
            &bob,
            &IdempotencyKey::parse("approve-gate-one").unwrap(),
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap();

    // The decision must land directly in GateTwo's waiting state:
    // one WaitingApproval task, visit_index 1, and a fresh pending
    // approval — not a Ready task awaiting a worker.
    let waiting = store.get_run(&auth, run.id).await.unwrap();
    let RunStatus::WaitingApproval {
        approval_id: second_id,
    } = waiting.status
    else {
        panic!("run must wait at GateTwo, got {:?}", waiting.status);
    };
    assert_ne!(second_id, approval_id);
    let tasks = store.list_tasks(&auth, run.id).await.unwrap();
    let gate_two: Vec<_> = tasks
        .iter()
        .filter(|t| t.state_name == StateName::parse("GateTwo").unwrap())
        .collect();
    assert_eq!(gate_two.len(), 1, "exactly one GateTwo task: {gate_two:?}");
    assert_eq!(gate_two[0].status, TaskStatus::WaitingApproval);
    assert_eq!(gate_two[0].visit_index, 1);
}

// #472: GateTwo's plan artifact is declared only by a state the run never
// visits, so approving GateOne must commit the decision and fail the run
// with the reason — not roll back into a 409 that repeats until timeout.
const GATE_TO_GATE_MISSING_YAML: &str = r#"
version: "1"
name: gate-to-gate-missing
start_at: Plan
default_max_output_bytes: 4194304
states:
  Plan:
    type: task
    action:
      kind: command
      argv: []
      workspace: writable_worktree
      network: disabled
      outputs:
        - plan.md
    idempotency: safe_to_repeat
    next: GateOne
  GateOne:
    type: wait_for_approval
    prompt: Approve one?
    plan_artifact: plan.md
    timeout_secs: 3600
    on_approve: GateTwo
    on_reject: Plan
  GateTwo:
    type: wait_for_approval
    prompt: Approve two?
    plan_artifact: report.md
    timeout_secs: 3600
    on_approve: Done
    on_reject: Plan
  Done:
    type: task
    action:
      kind: command
      argv: []
      workspace: writable_worktree
      network: disabled
      outputs:
        - report.md
    idempotency: safe_to_repeat
    end: true
"#;

#[sqlx::test(migrations = "./migrations")]
async fn gate_to_gate_with_unproduced_artifact_fails_run_instead_of_409(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "gate-to-gate-missing".to_owned(),
            workflow_yaml: GATE_TO_GATE_MISSING_YAML.to_owned(),
        },
        target: RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "0123456789abcdef0123456789abcdef01234567",
        )
        .unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("gate-to-gate-missing-run").unwrap(),
            &req,
            now,
        )
        .await
        .unwrap()
        .into_inner();

    let claimed = store
        .claim_next_task(
            &WorkerId::parse("worker-a").unwrap(),
            Duration::from_secs(60),
            now,
        )
        .await
        .unwrap()
        .expect("the run's first task must be claimable");
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ext_id,
            AttemptKind::Agent,
            now,
        )
        .await
        .unwrap();
    let artifact = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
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
                active_seconds_delta: 5,
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("GateOne").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: artifact.id,
                        plan_sha256: artifact.sha256.clone(),
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Approve one?".to_owned(),
                    timeout: Duration::from_secs(3600),
                    use_output_revision: false,
                },
            },
            now,
        )
        .await
        .unwrap();

    let waiting = store.get_run(&auth, run.id).await.unwrap();
    let RunStatus::WaitingApproval { approval_id } = waiting.status else {
        panic!("run must wait for approval, got {:?}", waiting.status);
    };

    let bob_id = store
        .grant_tenant_access("legacy", "github", "999002", TenantRole::Member, now)
        .await
        .unwrap();
    let bob = factory_core::identity::AuthContext {
        user_id: bob_id,
        role: TenantRole::Member,
        login: "bob".to_owned(),
        ..auth.clone()
    };
    // Must not error: the decision commits even though GateTwo's
    // artifact was never produced.
    store
        .decide_approval_idempotent(
            &bob,
            &IdempotencyKey::parse("approve-gate-one-missing").unwrap(),
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap();

    let failed = store.get_run(&auth, run.id).await.unwrap();
    let RunStatus::Failed {
        error_code,
        message,
    } = failed.status
    else {
        panic!("run must fail, got {:?}", failed.status);
    };
    assert_eq!(error_code, "InvalidTransition");
    assert!(
        message.contains("wait_for_approval artifact `report.md` was not produced"),
        "unexpected failure message: {message}"
    );
    // No second gate was entered.
    let tasks = store.list_tasks(&auth, run.id).await.unwrap();
    assert!(
        tasks
            .iter()
            .all(|t| t.state_name != StateName::parse("GateTwo").unwrap()),
        "GateTwo must not be entered: {tasks:?}"
    );
}
