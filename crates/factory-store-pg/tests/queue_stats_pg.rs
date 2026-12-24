#![allow(clippy::unwrap_used)]

use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use factory_core::ids::{IdempotencyKey, WorkerId};
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{QueueStats, QueueStatsStore, RunControlStore, RunWorkerStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;

mod common;

async fn create_run(store: &PgStore, key: &str, now: DateTime<Utc>) {
    let auth = common::test_auth(store).await;
    let request = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: Vec::new(),
        mcp_server_ids: Vec::new(),
    };
    store
        .create_run_idempotent(&auth, &IdempotencyKey::parse(key).unwrap(), &request, now)
        .await
        .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn queue_stats_count_claimable_tasks_and_live_leases(pool: PgPool) {
    let store = PgStore::new(pool);
    // Whole seconds survive the microsecond precision of `TIMESTAMPTZ`.
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let waited = chrono::Duration::seconds(90);
    assert_eq!(
        store.queue_stats(now).await.unwrap(),
        QueueStats {
            ready_tasks: 0,
            oldest_ready_age: Duration::ZERO,
            active_leases: 0,
        }
    );

    create_run(&store, "oldest", now - waited - waited).await;
    create_run(&store, "older", now - waited).await;
    create_run(&store, "newest", now).await;
    let worker = WorkerId::parse("worker-a").unwrap();
    store
        .claim_next_task(&worker, Duration::from_secs(60), now)
        .await
        .unwrap()
        .unwrap();

    // The claimed (oldest) task left the queue and holds the one live lease.
    assert_eq!(
        store.queue_stats(now).await.unwrap(),
        QueueStats {
            ready_tasks: 2,
            oldest_ready_age: waited.to_std().unwrap(),
            active_leases: 1,
        }
    );

    // An expired lease is not active; a quarantined task is not claimable.
    common::expire_leases(&store).await;
    sqlx::query(
        "UPDATE workflow_tasks SET quarantined_until = $1 \
         WHERE status = 'ready' AND updated_at < $2",
    )
    .bind(now + waited)
    .bind(now - chrono::Duration::seconds(1))
    .execute(store.pool())
    .await
    .unwrap();
    assert_eq!(
        store.queue_stats(now).await.unwrap(),
        QueueStats {
            ready_tasks: 1,
            oldest_ready_age: Duration::ZERO,
            active_leases: 0,
        }
    );
}
