//! Regression test for #246: archiving a repository cancels its queued work
//! items but must also queue the status-reporter outbox row (and the change
//! event, via the shared `notify_cancelled_tx`), so the GitHub issue comment
//! stops saying "Queued". The render context must still load for an archived
//! repository, or the queued comment could never be delivered.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use chrono::{TimeZone, Utc};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::ids::{IdempotencyKey, WorkItemId};
use factory_core::intake::{StatusOutboxStore, WebhookDeliveryStore, WorkItemStore};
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
async fn archive_cancels_and_queues_status_update(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 779,
                account_id: 779,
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
                forge_repository_id: 77900,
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
            &IdempotencyKey::parse("cancel-status-pg-wf").unwrap(),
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

    let item_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, source_kind, title, body, prompt, \
         workflow_id, status, creator_kind, requested_by_user_id, requested_by_login, \
         external_issue_number, next_dispatch_at, created_at, updated_at) \
         VALUES ($1, $2, $3, 'github_issue', 't', 'b', 'p', $4, 'queued', \
         'user', $5, 'alice', 42, $6, $6, $6)",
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

    store.archive_repository(&auth, repo.id, now).await.unwrap();

    let item = store
        .get_work_item(&auth, WorkItemId::from_uuid(item_id))
        .await
        .unwrap();
    assert_eq!(
        item.status,
        factory_core::intake::WorkItemStatus::Cancelled
    );

    // The reporter must find the cancelled item claimable, and the context
    // it renders the comment from must still load for the archived repo.
    let claimed = store
        .claim_due_outbox(Duration::from_secs(60), 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].work_item_id, WorkItemId::from_uuid(item_id));
    let ctx = store
        .load_outbox_render_context(auth.tenant_id, WorkItemId::from_uuid(item_id))
        .await
        .unwrap();
    assert!(ctx.is_some());
}
