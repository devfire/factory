//! The backlog dispatcher loop against PostgreSQL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::driver::{Call, world};
use common::fakes::FakeForge;
use factory_api::services::backlog_dispatcher::BacklogDispatcher;
use factory_core::events::EventBus;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::WorkflowId;
use factory_core::intake::{
    EnqueueOutcome, NewWorkItem, WorkItemCreator, WorkItemStatus, WorkItemStore, WorkPriority,
    WorkSourceKind,
};
use factory_core::model::LimitCeiling;
use factory_core::ports::SystemClock;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use factory_store_pg::PgEventBus;
use serde_json::json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn a_stuck_commit_lookup_does_not_delay_other_work(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);

    let mut create = Call::new(axum::http::Method::POST, "/v1/workflows", &w.admin);
    create.body = Some(
        json!({ "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml") })
            .to_string(),
    );
    let (status, workflow) = create.send(&w.router).await;
    assert_eq!(status, 201, "{workflow}");
    let workflow_id: Uuid = workflow["workflow"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Owner,
        login: "admin".to_owned(),
    };
    let connection = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 900,
                account_id: 900,
                account_login: "org900".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let repository = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 1000,
                owner: "org900".to_owned(),
                name: "app".to_owned(),
                clone_url: "https://github.com/org900/app.git".to_owned(),
                settings: RepositorySettings {
                    max_concurrent_runs: 4,
                    ..RepositorySettings::default()
                },
            },
            common::fixed_now(),
        )
        .await
        .unwrap();

    let enqueue = async |target_ref: &str| {
        let outcome = store
            .enqueue_work_item(
                &NewWorkItem {
                    tenant_id: w.admin_tenant,
                    repository_id: repository.id,
                    rule_id: None,
                    schedule_id: None,
                    source_id: None,
                    source_kind: WorkSourceKind::Manual,
                    external_dedup_key: None,
                    external_id: None,
                    external_url: None,
                    external_issue_number: None,
                    trigger_comment_id: None,
                    title: target_ref.to_owned(),
                    body: String::new(),
                    prompt: "Do it".to_owned(),
                    target_ref: target_ref.to_owned(),
                    workflow_id: WorkflowId::from_uuid(workflow_id),
                    verify_command: vec!["true".to_owned()],
                    limits: LimitCeiling::default(),
                    priority: WorkPriority::Normal,
                    initial_status: WorkItemStatus::Queued,
                    triage_required: false,
                    creator: WorkItemCreator::User {
                        user_id: w.admin_user,
                        login: "admin".to_owned(),
                    },
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        let EnqueueOutcome::Enqueued(item) = outcome else {
            panic!("unexpected dedup");
        };
        item.id
    };
    let status_of = async |id| store.get_work_item(&auth, id).await.unwrap().status;
    let until_running = async |id| {
        tokio::time::timeout(Duration::from_secs(5), async {
            while status_of(id).await != WorkItemStatus::Running {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("work item dispatched");
    };

    let stuck = enqueue("stuck").await;
    let dispatcher = BacklogDispatcher::new(
        store.clone(),
        store.clone(),
        Some(Arc::new(FakeForge)),
        Arc::new(SystemClock),
    );
    let loop_task = tokio::spawn(dispatcher.run_until_cancelled(bus.subscribe(), cancel.clone()));
    // Queued one after the other, so the second needs a scan made while the
    // stuck lookup is still in flight.
    let first = enqueue("main").await;
    until_running(first).await;
    let second = enqueue("main").await;
    until_running(second).await;
    assert_eq!(status_of(stuck).await, WorkItemStatus::Queued);

    loop_task.abort();
    cancel.cancel();
}
