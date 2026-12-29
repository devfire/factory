//! Regression test for #250: retrying a work item must obey the same
//! preconditions as enqueue — the per-tenant active-item cap, a live
//! repository, and a non-archived workflow.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::IntakeStoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::ids::{IdempotencyKey, WorkItemId};
use factory_core::intake::{MAX_ACTIVE_WORK_ITEMS_PER_TENANT, WorkItemStore};
use factory_core::model::CreateWorkflowRequest;
use factory_core::ports::WorkflowStore;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_store_pg::PgStore;
use sqlx::PgPool;

mod common;

use common::test_auth;

const WORKFLOW: &str =
    "version: \"1\"\nname: sweep\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

#[sqlx::test(migrations = "./migrations")]
async fn retry_respects_cap_and_live_repo_and_workflow(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 778,
                account_id: 778,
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
                forge_repository_id: 77800,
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
            &IdempotencyKey::parse("retry-pg-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "sweep".to_owned(),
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

    // One failed item to retry, plus enough queued items to fill the cap.
    let item_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, source_kind, title, body, prompt, \
         workflow_id, status, creator_kind, requested_by_user_id, requested_by_login, \
         next_dispatch_at, created_at, updated_at) \
         VALUES ($1, $2, $3, 'manual', 't', 'b', 'p', $4, 'failed', \
         'user', $5, 'alice', $6, $6, $6)",
    )
    .bind(item_id)
    .bind(auth.tenant_id)
    .bind(repo.id.as_uuid())
    .bind(workflow.id.as_uuid())
    .bind(auth.user_id)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, source_kind, title, body, prompt, \
         workflow_id, status, creator_kind, requested_by_user_id, requested_by_login, \
         next_dispatch_at, created_at, updated_at) \
         SELECT gen_random_uuid(), $1, $2, 'manual', 't', 'b', 'p', $3, 'queued', \
         'user', $4, 'alice', $5, $5, $5 \
         FROM generate_series(1, $6)",
    )
    .bind(auth.tenant_id)
    .bind(repo.id.as_uuid())
    .bind(workflow.id.as_uuid())
    .bind(auth.user_id)
    .bind(now)
    .bind(i64::try_from(MAX_ACTIVE_WORK_ITEMS_PER_TENANT).unwrap())
    .execute(store.pool())
    .await
    .unwrap();

    // At the cap, retry is refused like enqueue.
    let err = store
        .retry_work_item(&auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::WorkItemConflict { .. }),
        "expected cap conflict, got {err:?}"
    );

    // An archived workflow refuses the retry.
    store
        .archive_workflow(&auth, workflow.id, now)
        .await
        .unwrap();
    let err = store
        .retry_work_item(&auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::WorkflowArchived(_)),
        "expected archived workflow, got {err:?}"
    );

    // An archived repository refuses the retry.
    store.archive_repository(&auth, repo.id, now).await.unwrap();
    let err = store
        .retry_work_item(&auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::RepositoryNotFound(_)),
        "expected archived repository, got {err:?}"
    );
}
