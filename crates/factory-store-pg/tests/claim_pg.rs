#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::ids::{IdempotencyKey, WorkerId};
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource, TaskStatus};
use factory_core::ports::{
    LeaseFence, QueueStatsStore, RunControlStore, RunQueryStore, RunWorkerStore,
    ScheduleRetryTransition,
};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::time::Duration;

mod common;

fn request(limits: RunLimits) -> CreateRunRequest {
    CreateRunRequest {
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
        limits,
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_over_budget_retry_leaves_nothing_to_claim(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let limits = RunLimits::builder().max_active_seconds(5).build().unwrap();
    let run_id = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("over-budget").unwrap(),
            &request(limits),
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .id;
    let worker = WorkerId::parse("w1").unwrap();
    let lease = Duration::from_secs(60);
    let claimed = store
        .claim_next_task(&worker, lease, now)
        .await
        .unwrap()
        .unwrap();
    let retry = ScheduleRetryTransition {
        fence: LeaseFence {
            run_id,
            task_id: claimed.task.id,
            lease_owner: worker.clone(),
            lease_epoch: claimed.lease_epoch,
        },
        next_run_at: now,
        error_code: "HarnessError".to_owned(),
        message: "boom".to_owned().into(),
        artifacts: Vec::new(),
        active_seconds_delta: 5,
    };
    store.schedule_retry_fenced(retry, now).await.unwrap();
    let tasks = store.list_tasks(&auth, run_id).await.unwrap();
    assert_eq!(tasks[0].status, TaskStatus::Failed);

    // Rows left behind by older versions must stay out of the queue too.
    for status in ["retry_scheduled", "ready"] {
        sqlx::query("UPDATE workflow_tasks SET status = $1, next_run_at = $2")
            .bind(status)
            .bind(now)
            .execute(store.pool())
            .await
            .unwrap();
        let report = store.sweep_maintenance(now, 50).await.unwrap();
        assert_eq!(report.promoted_retries, 0);
        assert_eq!(store.queue_stats(now).await.unwrap().ready_tasks, 0);
        let next = store.claim_next_task(&worker, lease, now).await.unwrap();
        assert!(next.is_none());
    }

    let completed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM run_events WHERE run_id = $1 AND event_type = 'RunCompleted'",
    )
    .bind(run_id.as_uuid())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(completed, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_undecodable_oldest_task_is_quarantined_and_next_is_claimed(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let request = request(RunLimits::default());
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

#[sqlx::test(migrations = "./migrations")]
async fn pg_backlogged_tenant_does_not_starve_a_later_one(pool: PgPool) {
    let store = PgStore::new(pool);
    let flood = common::test_auth(&store).await;
    let mut late = flood.clone();
    late.tenant_id = uuid::Uuid::new_v4();
    late.tenant_slug = "late".to_owned();
    sqlx::query(
        "INSERT INTO tenants (id, kind, display_name, slug) \
         SELECT $1, kind, 'late', 'late' FROM tenants WHERE id = $2",
    )
    .bind(late.tenant_id)
    .bind(flood.tenant_id)
    .execute(store.pool())
    .await
    .unwrap();

    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let request = request(RunLimits::default());
    for (offset, auth) in (0..).zip([&flood, &flood, &flood, &late, &late]) {
        let key = IdempotencyKey::parse(&format!("run-{offset}")).unwrap();
        let created_at = now + chrono::Duration::seconds(offset);
        store
            .create_run_idempotent(auth, &key, &request, created_at)
            .await
            .unwrap();
    }

    let worker = WorkerId::parse("w1").unwrap();
    let claim = || async {
        store
            .claim_next_task(&worker, Duration::from_secs(60), now)
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(claim().await.tenant_id, flood.tenant_id);
    let second = claim().await;
    assert_eq!(second.tenant_id, late.tenant_id);
    // It is the flooding tenant's turn, but it still occupies a slot.
    sqlx::query("UPDATE workflow_tasks SET status = 'succeeded' WHERE id = $1")
        .bind(second.task.id.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(claim().await.tenant_id, late.tenant_id);
}
