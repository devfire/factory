#![allow(clippy::unwrap_used)]

use factory_store_pg::PgStore;

/// Seeded legacy-tenant auth: inserts the user row the actor FKs require.
#[allow(dead_code)]
pub async fn test_auth(store: &PgStore) -> factory_core::identity::AuthContext {
    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(user_id)
        .execute(store.pool())
        .await
        .unwrap();
    factory_core::identity::AuthContext {
        user_id,
        tenant_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
        tenant_slug: "legacy".to_owned(),
        role: factory_core::identity::TenantRole::Owner,
        login: "alice".to_owned(),
    }
}

/// Returns once a session of the test database waits for a lock.
#[allow(dead_code)]
pub async fn wait_until_blocked(store: &PgStore) {
    let poll = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(store.pool())
            .await
            .unwrap();
            if blocked {
                break;
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), poll)
        .await
        .unwrap();
}

/// Leases run on the database clock, so tests age the rows instead of `now`.
#[allow(dead_code)]
pub async fn expire_leases(store: &PgStore) {
    sqlx::query("UPDATE workflow_tasks SET lease_expires_at = now() WHERE status = 'running'")
        .execute(store.pool())
        .await
        .unwrap();
}
