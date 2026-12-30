//! Regression test for #547: the per-tenant schedule cap must hold under
//! concurrent creates.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::ids::IdempotencyKey;
use factory_core::intake::{
    MAX_SCHEDULES_PER_TENANT, MisfirePolicy, OverlapPolicy, ScheduleSpec, ScheduleStore,
    WorkPriority,
};
use factory_core::model::{CreateWorkflowRequest, LimitCeiling};
use factory_core::ports::WorkflowStore;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_store_pg::PgStore;
use sqlx::PgPool;

mod common;

use common::test_auth;

const WORKFLOW: &str =
    "version: \"1\"\nname: caps\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_creates_cannot_exceed_the_schedule_cap(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 777,
                account_id: 777,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            now,
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 77700,
                owner: conn.account_login,
                name: "app".to_owned(),
                clone_url: "https://github.com/acme/app.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Members,
                    ..RepositorySettings::default()
                },
            },
            now,
        )
        .await
        .unwrap();
    let (_, sha) = factory_core::dsl_exec::parse_workflow(WORKFLOW).unwrap();
    let workflow = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("caps-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "caps".to_owned(),
                description: String::new(),
                workflow_yaml: WORKFLOW.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow;

    let spec = |i: u64| ScheduleSpec {
        repository_id: repo.id,
        name: format!("s{i}"),
        enabled: true,
        cron_expr: "0 3 * * *".to_owned(),
        target_ref: "main".to_owned(),
        prompt: "Do it".to_owned(),
        workflow_id: workflow.id,
        verify_command: vec!["true".to_owned()],
        limits: LimitCeiling::default(),
        priority: WorkPriority::Normal,
        overlap_policy: OverlapPolicy::Skip,
        misfire_policy: MisfirePolicy::FireOnce,
    };

    for i in 0..(MAX_SCHEDULES_PER_TENANT - 1) {
        store.create_schedule(&auth, &spec(i), now).await.unwrap();
    }

    let first = {
        let (store, auth) = (store.clone(), auth.clone());
        let spec = spec(MAX_SCHEDULES_PER_TENANT);
        async move { store.create_schedule(&auth, &spec, now).await }
    };
    let second = {
        let (store, auth) = (store.clone(), auth.clone());
        let spec = spec(MAX_SCHEDULES_PER_TENANT + 1);
        async move { store.create_schedule(&auth, &spec, now).await }
    };
    let third = {
        let (store, auth) = (store.clone(), auth.clone());
        let spec = spec(MAX_SCHEDULES_PER_TENANT + 2);
        async move { store.create_schedule(&auth, &spec, now).await }
    };
    let fourth = {
        let (store, auth) = (store.clone(), auth.clone());
        let spec = spec(MAX_SCHEDULES_PER_TENANT + 3);
        async move { store.create_schedule(&auth, &spec, now).await }
    };
    let fifth = {
        let (store, auth) = (store.clone(), auth.clone());
        let spec = spec(MAX_SCHEDULES_PER_TENANT + 4);
        async move { store.create_schedule(&auth, &spec, now).await }
    };
    let (r0, r1, r2, r3, r4) = tokio::join!(first, second, third, fourth, fifth);
    let results = [r0, r1, r2, r3, r4];
    let created = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(
        created, 1,
        "exactly one create may pass the cap: {results:?}"
    );
    assert_eq!(
        results.iter().filter(|r| r.is_err()).count(),
        4,
        "the other creates must be refused at the cap: {results:?}"
    );

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM schedules WHERE tenant_id = $1 AND archived_at IS NULL",
    )
    .bind(auth.tenant_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(count, i64::try_from(MAX_SCHEDULES_PER_TENANT).unwrap());
}
