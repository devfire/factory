//! An idle worker has no fallback timer, so a ready task it cannot claim yet
//! must give it a time to come back. Every worker here listens to a bus that
//! never publishes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{Duration as ChronoDuration, Utc};
use factory_core::events::BroadcastEventBus;
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, RunId, WorkerId};
use factory_core::model::{RunStatus, TaskStatus};
use factory_core::ports::{RunControlStore, RunQueryStore, RunWorkerStore, SystemClock};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod common;
#[expect(dead_code, reason = "shared with worker_pg, which uses all of it")]
mod worker_support;

use worker_support::{StubHarness, StubMode, base_req};

async fn ready_run(store: &PgStore, auth: &AuthContext) -> RunId {
    store
        .create_run_idempotent(
            auth,
            &IdempotencyKey::parse("claim-due").unwrap(),
            &base_req(
                "walking-skeleton",
                include_str!("../../../examples/walking-skeleton.yaml"),
            ),
            Utc::now(),
        )
        .await
        .unwrap()
        .into_inner()
        .id
}

fn start_worker(store: &Arc<PgStore>) -> (CancellationToken, JoinHandle<()>) {
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-due").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(StubHarness::new(StubMode::Succeed)),
        Arc::new(SystemClock),
        Arc::new(BroadcastEventBus::default()),
    );
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let handle = tokio::spawn(async move { worker.run_until_cancelled(stop).await.unwrap() });
    (cancel, handle)
}

/// The first step of the example workflow ends at an approval gate.
async fn wait_until_executed(store: &PgStore, auth: &AuthContext, run_id: RunId) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !matches!(
            store.get_run(auth, run_id).await.unwrap().status,
            RunStatus::WaitingApproval { .. }
        ) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the worker must come back for the task without a notification");
}

#[sqlx::test(migrations = "./migrations")]
async fn claim_due_reflects_ready_and_quarantined_tasks(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc::now();
    assert_eq!(store.next_claim_due(now).await.unwrap(), None);

    ready_run(&store, &auth).await;
    assert_eq!(
        store.next_claim_due(Utc::now()).await.unwrap(),
        Some(Duration::ZERO)
    );

    sqlx::query("UPDATE workflow_tasks SET quarantined_until = $1")
        .bind(now + ChronoDuration::seconds(60))
        .execute(store.pool())
        .await
        .unwrap();
    let due = store.next_claim_due(now).await.unwrap().unwrap();
    assert!(due.abs_diff(Duration::from_secs(60)) < Duration::from_millis(10));
}

#[sqlx::test(migrations = "./migrations")]
async fn worker_claims_a_task_once_its_row_lock_is_released(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = common::test_auth(&store).await;
    let run_id = ready_run(&store, &auth).await;
    let mut lock = store.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM workflow_tasks FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();

    let (cancel, handle) = start_worker(&store);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let tasks = store.list_tasks(&auth, run_id).await.unwrap();
    assert_eq!(tasks[0].status, TaskStatus::Ready);

    // A rollback announces nothing.
    lock.rollback().await.unwrap();
    wait_until_executed(&store, &auth, run_id).await;
    cancel.cancel();
    handle.await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn worker_claims_a_task_once_its_quarantine_ends(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = common::test_auth(&store).await;
    let run_id = ready_run(&store, &auth).await;
    sqlx::query("UPDATE workflow_tasks SET quarantined_until = $1")
        .bind(Utc::now() + ChronoDuration::seconds(1))
        .execute(store.pool())
        .await
        .unwrap();

    let (cancel, handle) = start_worker(&store);
    wait_until_executed(&store, &auth, run_id).await;
    cancel.cancel();
    handle.await.unwrap();
}
