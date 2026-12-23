#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::ids::{IdempotencyKey, WorkerId};
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{RunControlStore, RunWorkerStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::time::Duration;

mod common;

#[sqlx::test(migrations = "./migrations")]
async fn pg_undecodable_oldest_task_is_quarantined_and_next_is_claimed(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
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
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let mut runs = Vec::new();
    for (offset, key) in [(0, "bad"), (1, "good")] {
        let key = IdempotencyKey::parse(key).unwrap();
        let created_at = now + chrono::Duration::seconds(offset);
        let run = store
            .create_run_idempotent(&auth, &key, &request, created_at)
            .await
            .unwrap();
        runs.push(run.into_inner().id);
    }
    let (bad, good) = (runs[0], runs[1]);
    sqlx::query("UPDATE workflow_runs SET limits_json = '{}'::jsonb WHERE id = $1")
        .bind(bad.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();

    let worker = WorkerId::parse("w1").unwrap();
    let claimed = store
        .claim_next_task(&worker, Duration::from_secs(60), now)
        .await
        .unwrap()
        .expect("the healthy task behind the bad one is claimed");
    assert_eq!(claimed.run.id, good);

    // A second replica with a skewed clock must not reclaim the live lease,
    // although `now` above is far from the database clock.
    let skewed = PgStore::new(store.pool().clone());
    let ahead = now + chrono::Duration::minutes(10);
    let report = skewed.sweep_maintenance(ahead, 50).await.unwrap();
    assert_eq!(report.reclaimed_ready, 0);
    common::expire_leases(&store).await;
    let report = skewed.sweep_maintenance(now, 50).await.unwrap();
    assert_eq!(report.reclaimed_ready, 1);

    let events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM run_events WHERE run_id = $1 AND event_type = 'TaskQuarantined'",
    )
    .bind(bad.as_uuid())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(events, 1);
}
