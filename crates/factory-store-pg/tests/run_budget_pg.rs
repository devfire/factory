//! PG tests for run ending / budget paths (#416 / #552): wall-clock sweep,
//! `max_transitions` through the real worker dispatch, lease renewal success,
//! and concurrent decisions / dispatches racing for a single slot.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use factory_core::error::RunStoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::AuthContext;
use factory_core::ids::{CommitSha, ExternalExecutionId, IdempotencyKey, StateName, WorkerId};
use factory_core::intake::{
    DispatchCandidate, DispatchOutcome, EnqueueOutcome, NewWorkItem, WorkItemCreator,
    WorkItemStatus, WorkItemStore, WorkPriority, WorkSourceKind,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, ApprovalStatus, AttemptKind, AttemptStatus,
    CreateRunRequest, LimitCeiling, RunEventKind, RunLimits, RunStatus, RunWorkflowSource,
    TaskStatus,
};
use factory_core::ports::{
    Clock, CompleteTaskTransition, LeaseFence, NextRunAction, PutArtifactRequest, RunControlStore,
    RunQueryStore, RunWorkerStore, WorkflowStore,
};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

mod common;
#[allow(dead_code)]
mod worker_support;

use common::test_auth;
use factory_core::ids::RelativeArtifactPath;
use worker_support::{MovableClock, StubHarness, StubMode, base_req};

fn t0() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap()
}

async fn create_run(
    store: &PgStore,
    auth: &AuthContext,
    key: &str,
    at: chrono::DateTime<Utc>,
) -> factory_core::model::WorkflowRun {
    store
        .create_run_idempotent(
            auth,
            &IdempotencyKey::parse(key).unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: CommitSha::parse("abc0000000000000000000000000000000000000")
                    .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            at,
        )
        .await
        .unwrap()
        .into_inner()
}

/// Drives a fresh walking-skeleton run to `WaitingApproval` with a large gate
/// timeout, returning the run and its pending approval id.
async fn drive_to_waiting_approval(
    store: &PgStore,
    auth: &AuthContext,
    key: &str,
    at: chrono::DateTime<Utc>,
) -> (
    factory_core::model::WorkflowRun,
    factory_core::ids::ApprovalId,
) {
    let run = create_run(store, auth, key, at).await;
    let worker_id = WorkerId::parse("w-gate").unwrap();
    let claimed = store
        .claim_next_task(&worker_id, Duration::from_secs(3600), at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.run.id, run.id);
    let art = store
        .put_artifact(
            auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            at,
        )
        .await
        .unwrap();
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: worker_id,
                    lease_epoch: claimed.lease_epoch,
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
                    timeout: Duration::from_hours(24),
                    use_output_revision: false,
                },
            },
            at,
        )
        .await
        .unwrap();
    let approval_id = store
        .get_latest_approval(auth, run.id)
        .await
        .unwrap()
        .unwrap()
        .id;
    (run, approval_id)
}

#[sqlx::test(migrations = "./migrations")]
async fn wall_clock_sweep_times_out_running_and_waiting_runs(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let at = t0();

    // A running run with a running attempt.
    let running_run = create_run(&store, &auth, "wall-running", at).await;
    let worker_id = WorkerId::parse("w-wall").unwrap();
    let claimed = store
        .claim_next_task(&worker_id, Duration::from_secs(3600), at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.run.id, running_run.id);
    store
        .record_attempt_started(
            &LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: worker_id.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ExternalExecutionId::fresh(),
            AttemptKind::Agent,
            at,
        )
        .await
        .unwrap();

    // A waiting_approval run whose gate is far from expiring, so only the
    // wall-clock step can end it.
    let (waiting_run, waiting_approval) =
        drive_to_waiting_approval(&store, &auth, "wall-waiting", at).await;

    let sweep_now = at + chrono::Duration::hours(1);
    let past_deadline = sweep_now - chrono::Duration::seconds(1);
    for run_id in [running_run.id, waiting_run.id] {
        sqlx::query("UPDATE workflow_runs SET wall_clock_deadline_at = $1 WHERE id = $2")
            .bind(past_deadline)
            .bind(run_id.as_uuid())
            .execute(store.pool())
            .await
            .unwrap();
    }

    let report = store.sweep_maintenance(sweep_now, 50).await.unwrap();
    assert_eq!(report.timed_out_runs, 2, "{report:?}");
    assert_eq!(report.expired_approvals, 0, "{report:?}");

    for run_id in [running_run.id, waiting_run.id] {
        assert_eq!(
            store.get_run(&auth, run_id).await.unwrap().status,
            RunStatus::TimedOut
        );
        let tasks = store.list_tasks(&auth, run_id).await.unwrap();
        assert!(
            tasks
                .iter()
                .all(|t| matches!(t.status, TaskStatus::Succeeded | TaskStatus::Cancelled)),
            "tasks for {run_id}: {tasks:?}"
        );
        assert!(tasks.iter().any(|t| t.status == TaskStatus::Cancelled));
        let events = store.list_events(&auth, run_id, 0, 100).await.unwrap();
        let timed_out: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == RunEventKind::RunTimedOut)
            .collect();
        assert_eq!(timed_out.len(), 1, "events for {run_id}: {events:?}");
        assert_eq!(
            timed_out[0]
                .payload_json
                .get("reason")
                .and_then(|v| v.as_str()),
            Some("wall_clock_deadline_exceeded")
        );
    }

    // The running run's attempt is cancelled by the sweep.
    let attempts = store.list_attempts(&auth, running_run.id).await.unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].status, AttemptStatus::Cancelled);
    assert!(attempts[0].finished_at.is_some());

    // The waiting run's pending approval is timed out by the wall-clock step.
    let approval = store
        .get_latest_approval(&auth, waiting_run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approval.id, waiting_approval);
    assert_eq!(approval.status, ApprovalStatus::TimedOut);
}

#[sqlx::test(migrations = "./migrations")]
async fn max_transitions_budget_stops_cyclic_workflow_via_worker(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let (clock, _) = MovableClock::at(t0());
    let harness = Arc::new(StubHarness::new(StubMode::Succeed));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-loop").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        clock.clone(),
        Arc::new(factory_core::events::BroadcastEventBus::default()),
    );

    // A cycle with a reachable terminal: Loop -> Decide -> (default) Loop.
    let loop_yaml = "version: \"1\"\nname: loop\nstart_at: Loop\nstates:\n  Loop:\n    type: pass\n    next: Decide\n  Decide:\n    type: choice\n    choices:\n      - condition: { string_equals: { variable: $.done, value: \"yes\" } }\n        next: Done\n    default: Loop\n  Done:\n    type: succeed\n";
    let mut req = base_req("loop", loop_yaml);
    req.limits = RunLimits::builder().max_transitions(3).build().unwrap();
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("budget-loop").unwrap(),
            &req,
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // Three pass transitions, then the fourth dispatch hits the budget.
    for _ in 0..4 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    let after = store.get_run(&auth, run.id).await.unwrap();
    assert_eq!(after.transitions_count, 3);
    let RunStatus::Failed {
        error_code,
        message,
    } = after.status
    else {
        panic!("expected Failed, got {:?}", after.status);
    };
    assert_eq!(error_code, "BudgetExceeded");
    assert!(
        message.contains("max_transitions exceeded"),
        "message: {message}"
    );
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());
}

#[sqlx::test(migrations = "./migrations")]
async fn renew_lease_with_correct_epoch_succeeds_and_lease_stays_usable(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let at = t0();
    let run = create_run(&store, &auth, "renew-ok", at).await;
    let worker_id = WorkerId::parse("w-renew").unwrap();
    let claimed = store
        .claim_next_task(&worker_id, Duration::from_secs(30), at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.run.id, run.id);
    let fence = LeaseFence {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        lease_owner: worker_id.clone(),
        lease_epoch: claimed.lease_epoch,
    };

    // Correct epoch: renewal succeeds and pushes the expiry out.
    store
        .renew_lease(&fence, Duration::from_secs(3600))
        .await
        .unwrap();
    let renewed_expiry: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT lease_expires_at FROM workflow_tasks WHERE id = $1")
            .bind(claimed.task.id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    let claimed_expiry = claimed.task.lease_expires_at.unwrap();
    assert!(
        renewed_expiry > claimed_expiry + chrono::Duration::minutes(30),
        "expiry {renewed_expiry} should be well past claimed {claimed_expiry}"
    );

    // The renewed lease is still usable: a fenced completion succeeds.
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence,
                output_json: serde_json::json!({}),
                output_revision: None,
                artifacts: Vec::new(),
                active_seconds_delta: 1,
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            at,
        )
        .await
        .unwrap();
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::Succeeded
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_approval_decisions_exactly_one_wins(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let at = t0();
    let (run, approval_id) = drive_to_waiting_approval(&store, &auth, "race-decide", at).await;

    // A second reviewer in the same tenant (distinct user id / login).
    let reviewer_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(reviewer_id)
        .execute(store.pool())
        .await
        .unwrap();
    let reviewer = AuthContext {
        user_id: reviewer_id,
        tenant_id: auth.tenant_id,
        tenant_slug: auth.tenant_slug.clone(),
        role: factory_core::identity::TenantRole::Owner,
        login: "bob".to_owned(),
    };

    let first = {
        let (store, auth) = (store.clone(), auth.clone());
        async move {
            store
                .decide_approval_idempotent(
                    &auth,
                    &IdempotencyKey::parse("review-alice").unwrap(),
                    run.id,
                    approval_id,
                    &ApprovalDecision::Approve { comment: None },
                    at,
                )
                .await
        }
    };
    let second = {
        let (store, reviewer) = (store.clone(), reviewer.clone());
        async move {
            store
                .decide_approval_idempotent(
                    &reviewer,
                    &IdempotencyKey::parse("review-bob").unwrap(),
                    run.id,
                    approval_id,
                    &ApprovalDecision::Approve { comment: None },
                    at,
                )
                .await
        }
    };
    let (r1, r2) = tokio::join!(first, second);
    let results = [r1, r2];
    let wins = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(wins, 1, "exactly one decision may win: {results:?}");
    let loser = results.iter().find(|r| r.is_err()).unwrap();
    assert!(
        matches!(loser, Err(RunStoreError::InvalidTransition { reason }) if reason.contains("is not pending")),
        "loser must be the not-pending conflict, got {loser:?}"
    );

    let approval = store
        .get_latest_approval(&auth, run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approval.status, ApprovalStatus::Approved);
    assert_eq!(
        store.get_run(&auth, run.id).await.unwrap().status,
        RunStatus::Running
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_dispatches_with_cap_one_claim_the_slot(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = t0();
    // Dispatch re-resolves the creator's live membership; `test_auth` only
    // inserts the user row, so add the membership it expects.
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) VALUES ($1, $2, 'owner', $3)",
    )
    .bind(auth.tenant_id)
    .bind(auth.user_id)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();

    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 779,
                account_id: 779,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            now,
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 77900,
                owner: conn.account_login,
                name: "app".to_owned(),
                clone_url: "https://github.com/acme/app.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Members,
                    max_concurrent_runs: 1,
                    ..RepositorySettings::default()
                },
            },
            now,
        )
        .await
        .unwrap();

    let workflow_yaml =
        "version: \"1\"\nname: done\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let (_, sha) = factory_core::dsl_exec::parse_workflow(workflow_yaml).unwrap();
    let workflow = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("dispatch-cap-wf").unwrap(),
            &factory_core::model::CreateWorkflowRequest {
                name: "done".to_owned(),
                description: String::new(),
                workflow_yaml: workflow_yaml.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow;

    let mut item_ids = Vec::new();
    for _ in 0..2 {
        let outcome = store
            .enqueue_work_item(
                &NewWorkItem {
                    tenant_id: auth.tenant_id,
                    repository_id: repo.id,
                    rule_id: None,
                    schedule_id: None,
                    source_id: None,
                    source_kind: WorkSourceKind::Manual,
                    external_dedup_key: None,
                    external_id: None,
                    external_url: None,
                    external_issue_number: None,
                    trigger_comment_id: None,
                    title: "t".to_owned(),
                    body: "b".to_owned(),
                    prompt: "p".to_owned(),
                    target_ref: "main".to_owned(),
                    workflow_id: workflow.id,
                    verify_command: vec!["true".to_owned()],
                    limits: LimitCeiling::default(),
                    priority: WorkPriority::Normal,
                    initial_status: WorkItemStatus::Queued,
                    triage_required: false,
                    creator: WorkItemCreator::User {
                        user_id: auth.user_id,
                        login: "alice".to_owned(),
                    },
                },
                now,
            )
            .await
            .unwrap();
        let EnqueueOutcome::Enqueued(item) = outcome else {
            panic!("items must enqueue, got {outcome:?}");
        };
        item_ids.push(item.id.as_uuid());
    }

    let candidate = |item_id: uuid::Uuid| DispatchCandidate {
        work_item_id: factory_core::ids::WorkItemId::from_uuid(item_id),
        tenant_id: auth.tenant_id,
        repository_id: repo.id,
        target_ref: "main".to_owned(),
        dispatch_error_count: 0,
    };
    let sha = CommitSha::parse("abc0000000000000000000000000000000000000").unwrap();

    let first = {
        let store = store.clone();
        let c = candidate(item_ids[0]);
        let sha = sha.clone();
        async move { store.dispatch_work_item(&c, &sha, now).await }
    };
    let second = {
        let store = store.clone();
        let c = candidate(item_ids[1]);
        let sha = sha.clone();
        async move { store.dispatch_work_item(&c, &sha, now).await }
    };
    let (r1, r2) = tokio::join!(first, second);
    let results = [r1, r2];
    for r in &results {
        assert!(r.is_ok(), "dispatch must not error: {results:?}");
    }
    let dispatched = results
        .iter()
        .filter(|r| matches!(r, Ok(DispatchOutcome::Dispatched(_))))
        .count();
    let at_capacity = results
        .iter()
        .filter(|r| matches!(r, Ok(DispatchOutcome::AtCapacity)))
        .count();
    assert_eq!(dispatched, 1, "{results:?}");
    assert_eq!(at_capacity, 1, "{results:?}");

    let active_runs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workflow_runs WHERE tenant_id = $1 AND repository_id = $2",
    )
    .bind(auth.tenant_id)
    .bind(repo.id.as_uuid())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(active_runs, 1);
}
