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

/// Returns once some backend is waiting on a lock held by `holder`'s session.
async fn wait_until_blocking(pool: &PgPool, holder: &mut sqlx::PgConnection) {
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(holder)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("nothing blocked on the held lock");
}

#[sqlx::test(migrations = "./migrations")]
async fn cancel_deadlocks_with_claim_of_just_inserted_task_and_retries(pool: PgPool) {
    // #466: a cancel locks the run's tasks, then its row. A task inserted in
    // between is not locked, so a claim holding it and waiting for the run
    // row deadlocks with the cancel's task update. The cancel must retry,
    // and end the new task's running attempt.
    let store = PgStore::new(pool.clone());
    let auth = test_auth(&store).await;
    let run_id = create(&store, &auth, "cancel-deadlock-run").await;

    // Stall the cancel on the run row, after it has locked the tasks. This
    // lock mode still admits the foreign-key check of the insert below.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM workflow_runs WHERE id = $1 FOR NO KEY UPDATE")
        .bind(run_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
    let cancel = tokio::spawn({
        let (store, auth) = (PgStore::new(pool.clone()), auth.clone());
        async move {
            store
                .cancel_run_idempotent(
                    &auth,
                    &IdempotencyKey::parse("cancel-deadlock").unwrap(),
                    run_id,
                    now(),
                )
                .await
        }
    });
    wait_until_blocking(&pool, &mut blocker).await;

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

    // The claim side holds T2; released from the run row, the cancel then
    // blocks on it, and the claim's run update closes the cycle.
    let mut claim = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM workflow_tasks WHERE id = $1 FOR UPDATE")
        .bind(t2)
        .execute(&mut *claim)
        .await
        .unwrap();
    blocker.commit().await.unwrap();
    wait_until_blocking(&pool, &mut claim).await;
    // The cancel has waited longest, so PostgreSQL aborts it, not the claim.
    sqlx::query("UPDATE workflow_runs SET updated_at = $1 WHERE id = $2")
        .bind(now())
        .bind(run_id.as_uuid())
        .execute(&mut *claim)
        .await
        .expect("the claim side must survive the deadlock");
    claim.rollback().await.unwrap();

    let outcome = cancel.await.unwrap().expect("cancel must retry");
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
