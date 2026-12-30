//! Forge connections, repositories and run permissions (issue #145).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;

use chrono::{TimeZone, Utc};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::IdentityStore;
use factory_core::identity::{AuthContext, ExternalIdentity, TenantRole};
use factory_core::repository::{
    NewRepository, Repository, RepositorySettings, RepositorySettingsPatch, RepositoryStore,
    RunAccess, WorkflowPolicy,
};
use factory_store_pg::PgStore;
use sqlx::PgPool;

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
}

/// A new user who owns a new personal tenant.
async fn owner(store: &PgStore, subject: &str) -> AuthContext {
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: format!("user-{subject}"),
                email: None,
            },
            &[],
            now(),
        )
        .await
        .unwrap();
    AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: format!("t-{subject}"),
        role: TenantRole::Owner,
        login: format!("user-{subject}"),
    }
}

fn installation(id: i64) -> VerifiedInstallation {
    VerifiedInstallation {
        installation_id: id,
        account_id: id,
        account_login: format!("org{id}"),
        account_type: ForgeAccountType::Organization,
    }
}

async fn register(store: &PgStore, auth: &AuthContext, installation_id: i64) -> Repository {
    let connection = store
        .insert_connection(auth, "github.com", &installation(installation_id), now())
        .await
        .unwrap();
    store
        .create_repository(
            auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: installation_id * 10,
                owner: connection.account_login,
                name: "app".to_owned(),
                clone_url: format!("https://github.com/org{installation_id}/app.git"),
                settings: RepositorySettings::default(),
            },
            now(),
        )
        .await
        .unwrap()
}

/// Returns once a session of the test database waits for a lock.
async fn wait_until_blocked(store: &PgStore) {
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

#[sqlx::test(migrations = "./migrations")]
async fn a_settings_patch_keeps_a_concurrent_access_change(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = owner(&store, "1").await;
    let repository = register(&store, &alice, 1).await;

    // Another admin's restriction, written but not yet committed.
    let mut other = store.pool().begin().await.unwrap();
    sqlx::query("UPDATE repositories SET run_access = 'users' WHERE id = $1")
        .bind(repository.id.as_uuid())
        .execute(&mut *other)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO repository_run_users (tenant_id, repository_id, user_id) VALUES ($1, $2, $3)",
    )
    .bind(alice.tenant_id)
    .bind(repository.id.as_uuid())
    .bind(alice.user_id)
    .execute(&mut *other)
    .await
    .unwrap();
    let patch = RepositorySettingsPatch {
        workflow_policy: Some(WorkflowPolicy::SavedOnly),
        ..RepositorySettingsPatch::default()
    };
    let (patched, ()) = tokio::join!(
        store.update_repository(&alice, repository.id, patch, now()),
        async {
            wait_until_blocked(&store).await;
            other.commit().await.unwrap();
        }
    );

    let settings = patched.unwrap().settings;
    assert_eq!(
        settings.run_access,
        RunAccess::Users(BTreeSet::from([alice.user_id]))
    );
    assert_eq!(settings.workflow_policy, WorkflowPolicy::SavedOnly);
}
