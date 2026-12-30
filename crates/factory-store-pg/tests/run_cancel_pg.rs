//! Run cancellation (#130): pending and running runs, fencing of the
//! active lease, waiting-for-approval runs, idempotent replay, and the
//! single-terminal-state rule against other terminal statuses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{IdempotencyKey, RunId, WorkerId};
use factory_core::model::{
    ApprovalDecision, ApprovalStatus, AttemptKind, AttemptStatus, IdempotentOutcome, RunStatus,
    TaskStatus,
};
use factory_core::ports::{Clock, LeaseFence, RunControlStore, RunQueryStore, RunWorkerStore};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

mod common;
#[allow(dead_code)]
mod worker_support;

use common::test_auth;
use worker_support::{MovableClock, StubHarness, StubMode, base_req};

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap()
}

async fn create(store: &PgStore, auth: &factory_core::identity::AuthContext, key: &str) -> RunId {
    store
        .create_run_idempotent(
            auth,
            &IdempotencyKey::parse(key).unwrap(),
            &base_req(
                "walking-skeleton",
                include_str!("../../../examples/walking-skeleton.yaml"),
            ),
            now(),
        )
        .await
        .unwrap()
        .into_inner()
        .id
}

#[sqlx::test(migrations = "./migrations")]
async fn cancel_pending_run_and_terminal_conflicts(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let run_id = create(&store, &auth, "cancel-pending-run").await;

    let cancelled = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-pending").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(cancelled, IdempotentOutcome::Created(_)));
    assert_eq!(cancelled.into_inner().status, RunStatus::Cancelled);

    // Same key replays; a fresh key on the cancelled run also succeeds.
    let replay = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-pending").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(replay, IdempotentOutcome::Replayed(_)));
    let again = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-pending-2").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    assert_eq!(again.into_inner().status, RunStatus::Cancelled);

    // Tasks are cancelled and no terminal event is duplicated.
    let tasks = store.list_tasks(&auth, run_id).await.unwrap();
    assert!(tasks.iter().all(|t| t.status == TaskStatus::Cancelled));
    let events = store.list_events(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.event_type.as_str() == "RunCompleted")
            .count(),
        1
    );

    // Another terminal state cannot be cancelled: exactly one wins.
    sqlx::query("UPDATE workflow_runs SET status = 'succeeded' WHERE id = $1")
        .bind(run_id.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
    let conflict = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-succeeded").unwrap(),
            run_id,
            now(),
        )
        .await;
    assert!(
        matches!(conflict, Err(RunStoreError::InvalidTransition { .. })),
        "{conflict:?}"
    );

    // Unknown and cross-tenant runs are indistinguishable.
    let missing = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-missing").unwrap(),
            RunId::new(),
            now(),
        )
        .await;
    assert!(matches!(missing, Err(RunStoreError::RunNotFound(_))));
}

#[sqlx::test(migrations = "./migrations")]
async fn cancel_running_run_fences_lease(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let run_id = create(&store, &auth, "cancel-running-run").await;

    let claimed = store
        .claim_next_task(
            &WorkerId::parse("worker-1").unwrap(),
            Duration::from_secs(60),
            now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.run.id, run_id);
    let fence = LeaseFence {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        lease_owner: claimed.lease_owner.clone(),
        lease_epoch: claimed.lease_epoch,
    };
    let attempt = store
        .record_attempt_started(
            &fence,
            &factory_core::ids::ExternalExecutionId::for_attempt(run_id, claimed.task.id, 1),
            AttemptKind::Agent,
            now(),
        )
        .await
        .unwrap();

    store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-running").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();

    // The fence is gone: the heartbeater's next renewal fails stale, so
    // it cancels the in-flight harness execution.
    let renew = store.renew_lease(&fence, Duration::from_secs(60)).await;
    assert!(
        matches!(renew, Err(RunStoreError::StaleLease { .. })),
        "{renew:?}"
    );
    let tasks = store.list_tasks(&auth, run_id).await.unwrap();
    assert_eq!(tasks[0].status, TaskStatus::Cancelled);
    assert!(tasks[0].lease_owner.is_none());
    assert!(tasks[0].lease_epoch.as_i64() > claimed.lease_epoch.as_i64());
    let attempts = store.list_attempts(&auth, run_id).await.unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].id, attempt.id);
    assert_eq!(attempts[0].status, AttemptStatus::Cancelled);
    assert!(attempts[0].finished_at.is_some());
}

#[sqlx::test(migrations = "./migrations")]
async fn cancel_waiting_approval_run(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let harness = Arc::new(StubHarness::new(StubMode::Succeed));
    let (clock, _) = MovableClock::at(now());
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("worker-1").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        clock.clone(),
        Arc::new(factory_core::events::BroadcastEventBus::default()),
    );
    let run_id = create(&store, &auth, "cancel-waiting-run").await;

    // DraftPlan -> pauses at WaitForApproval.
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    let status = store.get_run(&auth, run_id).await.unwrap().status;
    let RunStatus::WaitingApproval { approval_id } = status else {
        panic!("run must wait for approval, got {status:?}");
    };

    store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-waiting").unwrap(),
            run_id,
            clock.now(),
        )
        .await
        .unwrap();

    assert_eq!(
        store.get_run(&auth, run_id).await.unwrap().status,
        RunStatus::Cancelled
    );
    let approval = store
        .get_latest_approval(&auth, run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approval.id, approval_id);
    assert_eq!(approval.status, ApprovalStatus::Cancelled);
    assert!(approval.resolved_at.is_some());
    let tasks = store.list_tasks(&auth, run_id).await.unwrap();
    assert!(
        tasks
            .iter()
            .all(|t| matches!(t.status, TaskStatus::Succeeded | TaskStatus::Cancelled))
    );
    assert!(tasks.iter().any(|t| t.status == TaskStatus::Cancelled));

    // The cancelled gate can no longer be decided.
    let decide = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("decide-cancelled").unwrap(),
            run_id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            clock.now(),
        )
        .await;
    assert!(
        matches!(decide, Err(RunStoreError::InvalidTransition { .. })),
        "{decide:?}"
    );
}
