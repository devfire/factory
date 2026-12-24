//! Forge connections, repositories and run permissions (issue #145).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::IdentityStore;
use factory_core::identity::{AuthContext, ExternalIdentity, TenantRole};
use factory_core::ids::{IdempotencyKey, RepositoryId, Sha256Hex};
use factory_core::model::{
    CostUsd, CreateRunRequest, LimitCeiling, RunLimits, RunTarget, RunWorkflowSource,
};
use factory_core::ports::RunControlStore;
use factory_core::repository::{
    ForgeConnectRequest, NewRepository, Repository, RepositorySettings, RepositorySettingsPatch,
    RepositoryStore, RunAccess, WorkflowPolicy,
};
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;

const WF: &str =
    "version: \"1\"\nname: demo\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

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

fn run_request(id: RepositoryId) -> CreateRunRequest {
    CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "demo".to_owned(),
            workflow_yaml: WF.to_owned(),
        },
        target: RunTarget::Repository(id),
        base_commit_sha: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
        prompt: "do it".to_owned(),
        verify_command: Vec::new(),
        limits: RunLimits::default(),
        llm_provider_ids: Vec::new(),
        mcp_server_ids: Vec::new(),
    }
}

async fn start(
    store: &PgStore,
    auth: &AuthContext,
    key: &str,
    req: &CreateRunRequest,
) -> Result<factory_core::model::WorkflowRun, StoreError> {
    store
        .create_run_idempotent(auth, &IdempotencyKey::parse(key).unwrap(), req, now())
        .await
        .map(factory_core::model::IdempotentOutcome::into_inner)
}

#[sqlx::test(migrations = "./migrations")]
async fn tenants_cannot_reach_each_others_repositories(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = owner(&store, "1").await;
    let bob = owner(&store, "2").await;
    let alices = register(&store, &alice, 1).await;
    let bobs = register(&store, &bob, 2).await;

    assert!(matches!(
        store.get_repository(&bob, alices.id).await,
        Err(StoreError::RepositoryNotFound(_))
    ));
    assert!(matches!(
        start(&store, &bob, "steal", &run_request(alices.id)).await,
        Err(StoreError::RepositoryNotFound(_))
    ));
    // The worker resolves credentials by (tenant, repository).
    assert!(matches!(
        store.repository_grant(bob.tenant_id, alices.id).await,
        Err(StoreError::RepositoryNotFound(_))
    ));
    let grant = store
        .repository_grant(bob.tenant_id, bobs.id)
        .await
        .unwrap();
    assert_eq!(grant.installation_id, 2);
    // Neither can register against the other's connection.
    assert!(matches!(
        store
            .create_repository(
                &bob,
                &NewRepository {
                    connection_id: alices.connection_id,
                    forge_repository_id: 99,
                    owner: "org1".to_owned(),
                    name: "other".to_owned(),
                    clone_url: "https://github.com/org1/other.git".to_owned(),
                    settings: RepositorySettings::default(),
                },
                now(),
            )
            .await,
        Err(StoreError::ForgeConnectionNotFound(_))
    ));
    // Nor claim the other's installation.
    assert!(matches!(
        store
            .insert_connection(&bob, "github.com", &installation(1), now())
            .await,
        Err(StoreError::RepositoryConflict { .. })
    ));
}

#[sqlx::test(migrations = "./migrations")]
async fn a_connect_request_answers_only_its_starter_once(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = owner(&store, "1").await;
    let bob = owner(&store, "2").await;
    let state = Sha256Hex::digest_bytes(b"state");
    let request = ForgeConnectRequest {
        state_sha256: state.clone(),
        code_verifier: SecretString::from("verifier"),
        tenant_id: alice.tenant_id,
        user_id: alice.user_id,
        account: "org1".to_owned(),
        expires_at: now() + Duration::minutes(10),
        created_at: now(),
    };
    let member = AuthContext {
        role: TenantRole::Member,
        ..alice.clone()
    };
    assert!(matches!(
        store.create_connect_request(&member, &request).await,
        Err(StoreError::Forbidden { .. })
    ));
    store
        .create_connect_request(&alice, &request)
        .await
        .unwrap();

    let consume = |auth: &AuthContext, at| {
        let (store, auth, state) = (store.clone(), auth.clone(), state.clone());
        async move { store.consume_connect_request(&auth, &state, at).await }
    };
    assert!(consume(&bob, now()).await.unwrap().is_none());
    assert!(
        consume(&alice, now() + Duration::hours(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(consume(&alice, now()).await.unwrap().is_some());
    assert!(consume(&alice, now()).await.unwrap().is_none());
}

#[sqlx::test(migrations = "./migrations")]
async fn repository_policy_governs_new_runs(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = owner(&store, "1").await;
    let repository = register(&store, &alice, 1).await;
    let member = AuthContext {
        role: TenantRole::Member,
        ..alice.clone()
    };

    let environment = BTreeMap::from([("REGION".to_owned(), "eu".to_owned())]);
    let admins_only = RepositorySettingsPatch {
        environment: Some(environment.clone()),
        limits: Some(LimitCeiling {
            max_cost_usd: Some(CostUsd::try_from_micros(1_000_000).unwrap()),
            ..LimitCeiling::default()
        }),
        run_access: Some(RunAccess::Admins),
        ..RepositorySettingsPatch::default()
    };
    store
        .update_repository(&alice, repository.id, admins_only, now())
        .await
        .unwrap();

    assert!(matches!(
        start(&store, &member, "member", &run_request(repository.id)).await,
        Err(StoreError::Forbidden { .. })
    ));
    let run = start(&store, &alice, "admin", &run_request(repository.id))
        .await
        .unwrap();
    assert_eq!(run.repository_id, Some(repository.id));
    assert_eq!(run.repo_url, repository.clone_url);
    assert_eq!(run.requested_by, "user-1");
    assert_eq!(run.environment, environment);
    assert_eq!(run.limits.max_cost_usd().as_micros(), 1_000_000);

    let saved_only = RepositorySettingsPatch {
        run_access: Some(RunAccess::Members),
        workflow_policy: Some(WorkflowPolicy::SavedOnly),
        ..RepositorySettingsPatch::default()
    };
    store
        .update_repository(&alice, repository.id, saved_only, now())
        .await
        .unwrap();
    assert!(matches!(
        start(&store, &member, "inline", &run_request(repository.id)).await,
        Err(StoreError::Forbidden { .. })
    ));
    let mut no_workflow = run_request(repository.id);
    no_workflow.workflow = RunWorkflowSource::RepositoryDefault;
    assert!(matches!(
        start(&store, &alice, "no-default", &no_workflow).await,
        Err(StoreError::InvalidRepositoryRequest { .. })
    ));

    // Run access can name only members of the tenant.
    let stranger = owner(&store, "2").await;
    let outsiders = RepositorySettingsPatch {
        run_access: Some(RunAccess::Users(BTreeSet::from([stranger.user_id]))),
        ..RepositorySettingsPatch::default()
    };
    assert!(matches!(
        store
            .update_repository(&alice, repository.id, outsiders, now())
            .await,
        Err(StoreError::InvalidRepositoryRequest { .. })
    ));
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
            common::wait_until_blocked(&store).await;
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

#[sqlx::test(migrations = "./migrations")]
async fn disconnecting_removes_access(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = owner(&store, "1").await;
    let repository = register(&store, &alice, 1).await;
    store
        .disconnect(&alice, repository.connection_id, now())
        .await
        .unwrap();
    assert!(matches!(
        store.repository_grant(alice.tenant_id, repository.id).await,
        Err(StoreError::RepositoryNotFound(_))
    ));
    assert!(matches!(
        start(&store, &alice, "after", &run_request(repository.id)).await,
        Err(StoreError::RepositoryNotFound(_))
    ));
    // The installation is free to be connected again.
    let bob = owner(&store, "2").await;
    store
        .insert_connection(&bob, "github.com", &installation(1), now())
        .await
        .unwrap();
}
