//! Done-when #4: a schedule fires once per occurrence across replicas and
//! restarts, and a broken schedule does not hold back a healthy one.

#![allow(clippy::unwrap_used)]

use chrono::{DateTime, TimeDelta, Utc};
use factory_core::intake::{FireOutcome, ScheduleStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use uuid::Uuid;

async fn fire_from_replicas(pool: &PgPool, now: DateTime<Utc>) -> Vec<FireOutcome> {
    let mut replicas = tokio::task::JoinSet::new();
    for _ in 0..5 {
        // A fresh store per task, as after a restart: no in-memory state.
        let store = PgStore::new(pool.clone());
        replicas.spawn(async move {
            let mut outcomes = Vec::new();
            for due in store.list_due_schedules(now, 10).await.unwrap() {
                outcomes.push(store.fire_schedule(&due, now).await.unwrap());
            }
            outcomes
        });
    }
    replicas.join_all().await.concat()
}

#[sqlx::test(migrations = "./migrations")]
async fn replicas_fire_once_and_isolate_a_broken_schedule(pool: PgPool) {
    let tenant = Uuid::new_v4();
    let connection = Uuid::new_v4();
    let repository = Uuid::new_v4();
    let healthy = Uuid::new_v4();
    let broken = Uuid::new_v4();
    let now: DateTime<Utc> = "2026-03-01T12:00:00Z".parse().unwrap();

    sqlx::query(
        "INSERT INTO tenants (id, slug, display_name, kind) VALUES ($1, 't', 't', 'organization')",
    )
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forge_connections (id, tenant_id, host, installation_id, \
             account_id, account_login, account_type, created_at) \
         VALUES ($1, $2, 'github.com', 1, 1, 'acme', 'organization', NOW())",
    )
    .bind(connection)
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO repositories (id, tenant_id, connection_id, forge_repository_id, owner, \
             name, clone_url, run_access, workflow_policy, created_at, updated_at) \
         VALUES ($1, $2, $3, 1, 'acme', 'app', 'https://github.com/acme/app.git', \
             'members', 'any', NOW(), NOW())",
    )
    .bind(repository)
    .bind(tenant)
    .bind(connection)
    .execute(&pool)
    .await
    .unwrap();
    // Schedules name an explicit workflow (migration 0029): seed one revision.
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, tenant_id, name, description, latest_revision, \
             created_by, created_at, updated_at) \
         VALUES ($1, $2, 'sched-wf', '', 1, 'admin', NOW(), NOW())",
    )
    .bind(workflow)
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workflow_revisions (workflow_id, tenant_id, revision, workflow_yaml, \
             workflow_sha256, created_by, created_at) \
         VALUES ($1, $2, 1, 'version: \"1\"\nname: sched-wf\nstart_at: Done\n\
             states:\n  Done:\n    type: succeed\n', 'x', 'admin', NOW())",
    )
    .bind(workflow)
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap();
    for (id, name, cron) in [
        (healthy, "healthy", "* * * * *"),
        (broken, "broken", "not a cron"),
    ] {
        sqlx::query(
            "INSERT INTO schedules (id, tenant_id, repository_id, workflow_id, name, cron_expr, \
                 prompt, overlap_policy, misfire_policy, created_by_login, next_fire_at, \
                 created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'p', 'skip', 'fire_once', 'admin', $7, $7, $7)",
        )
        .bind(id)
        .bind(tenant)
        .bind(repository)
        .bind(workflow)
        .bind(name)
        .bind(cron)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }

    let outcomes = fire_from_replicas(&pool, now).await;
    let enqueued = |o: &&FireOutcome| matches!(o, FireOutcome::Enqueued(_));
    let failed = |o: &&FireOutcome| matches!(o, FireOutcome::Failed { .. });
    assert_eq!(outcomes.iter().filter(enqueued).count(), 1, "{outcomes:?}");
    assert_eq!(outcomes.iter().filter(failed).count(), 1, "{outcomes:?}");
    let failures: i32 =
        sqlx::query_scalar("SELECT consecutive_failures FROM schedules WHERE id = $1")
            .bind(broken)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(failures, 1, "replicas count one failure once");

    // The next occurrence overlaps the still-queued item, so nothing is added.
    let later = now + TimeDelta::minutes(1);
    let outcomes = fire_from_replicas(&pool, later).await;
    assert!(!outcomes.iter().any(|o| enqueued(&o)), "{outcomes:?}");
    let items: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM work_items WHERE schedule_id = $1")
        .bind(healthy)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(items, 1);
}
