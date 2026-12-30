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
    ApprovalDecision, ApprovalStatus, AttemptKind, AttemptStatus, RunStatus, TaskStatus,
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
    assert!(cancelled.transitioned);
    assert_eq!(cancelled.run.status, RunStatus::Cancelled);

    // Same key replays; a fresh key on the cancelled run also succeeds
    // but does not transition again (#467).
    let replay = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-pending").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    assert!(!replay.transitioned);
    let again = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-pending-2").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    assert!(!again.transitioned);
    assert_eq!(again.run.status, RunStatus::Cancelled);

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

#[sqlx::test(migrations = "./migrations")]
async fn cancel_deadlocks_with_claim_of_just_inserted_task_and_retries(pool: PgPool) {
    // #466: a claim holding a just-inserted task T2 and waiting for the
    // run row deadlocks with a cancel holding the run row and waiting
    // for T2. PostgreSQL aborts one side with 40P01; cancelling (which
    // retries on deadlock) must still succeed, and T2's running attempt
    // must be ended by the run_id join, not the earlier locked id list.
    let store = PgStore::new(pool.clone());
    let auth = test_auth(&store).await;
    let run_id = create(&store, &auth, "cancel-deadlock-run").await;

    // Insert T2 and a running attempt for it, as a completing step would.
    let t2: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_tasks \
             (id, run_id, state_name, status, idempotency_policy, created_at, updated_at) \
         SELECT gen_random_uuid(), run_id, state_name, 'ready', idempotency_policy, $2, $2 \
         FROM workflow_tasks WHERE run_id = $1 RETURNING id",
    )
    .bind(run_id.as_uuid())
    .bind(now())
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO task_attempts \
             (id, task_id, attempt_number, external_execution_id, status, started_at) \
         VALUES (gen_random_uuid(), $1, 1, 'ext-t2', 'running', $2)",
    )
    .bind(t2)
    .bind(now())
    .execute(&pool)
    .await
    .unwrap();

    // Two connections: one holds the run row and then updates tasks by
    // run_id (the cancel order), the other holds T2 and then updates
    // the run row (the claim order). They must deadlock (40P01).
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel::<()>();
    let pool_b = pool.clone();
    let cancel_side = tokio::spawn(async move {
        let mut tx = pool_b.begin().await.unwrap();
        sqlx::query_scalar::<_, uuid::Uuid>(
            "SELECT id FROM workflow_runs WHERE id = $1 FOR UPDATE",
        )
        .bind(run_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(locked_tx.send(()).is_ok());
        // Blocks on T2, held by the claim side below.
        sqlx::query("UPDATE workflow_tasks SET status = 'cancelled' WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .execute(&mut *tx)
            .await
    });
    locked_rx.await.unwrap();

    let mut claim_tx = pool.begin().await.unwrap();
    sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM workflow_tasks WHERE id = $1 FOR UPDATE")
        .bind(t2)
        .fetch_one(&mut *claim_tx)
        .await
        .unwrap();
    // Blocks on the run row, held by the cancel side: deadlock.
    let claim_res = sqlx::query("UPDATE workflow_runs SET updated_at = $1 WHERE id = $2")
        .bind(now())
        .bind(run_id.as_uuid())
        .execute(&mut *claim_tx)
        .await;
    let cancel_res = cancel_side.await.unwrap();
    let deadlock = [claim_res, cancel_res].iter().any(|res| {
        res.as_ref().is_err_and(|err| {
            err.as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .is_some_and(|code| code == "40P01")
        })
    });
    assert!(deadlock, "expected a 40P01 deadlock between the two orders");
    drop(claim_tx);

    // The store cancel retries on deadlock and ends T2's attempt.
    let outcome = store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-deadlock").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    assert!(outcome.transitioned);
    let attempts = store.list_attempts(&auth, run_id).await.unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].status, AttemptStatus::Cancelled);
}

#[sqlx::test(migrations = "./migrations")]
async fn change_request_url_is_recorded_unfenced_after_cancel(pool: PgPool) {
    // #464: a pull request created just before/after a cancel exists;
    // recording its URL must not be fenced by the cancelled lease.
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let run_id = create(&store, &auth, "cancel-cr-run").await;
    store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel-cr").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    store
        .record_published_change_request(run_id, "https://example.com/pull/1", now())
        .await
        .unwrap();
    // First URL wins.
    store
        .record_published_change_request(run_id, "https://example.com/pull/2", now())
        .await
        .unwrap();
    let run = store.get_run(&auth, run_id).await.unwrap();
    assert_eq!(
        run.change_request_url.as_deref(),
        Some("https://example.com/pull/1")
    );
}
