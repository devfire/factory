//! The backlog dispatcher and scheduler loops against PostgreSQL.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::driver::{Call, world};
use common::fakes::FakeForge;
use factory_api::services::backlog_dispatcher::BacklogDispatcher;
use factory_api::services::scheduler_loop::SchedulerLoop;
use factory_core::events::{BroadcastEventBus, EventBus};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{RepositoryId, WorkItemId, WorkflowId};
use factory_core::intake::{
    EnqueueOutcome, MisfirePolicy, NewWorkItem, OverlapPolicy, ScheduleSpec, ScheduleStore,
    WorkItemCreator, WorkItemStatus, WorkItemStore, WorkPriority, WorkSourceKind,
};
use factory_core::model::LimitCeiling;
use factory_core::ports::SystemClock;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use factory_store_pg::{PgEventBus, PgStore};
use serde_json::json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct Fixture {
    store: Arc<PgStore>,
    auth: AuthContext,
    repository_id: RepositoryId,
    workflow_id: WorkflowId,
}

/// A tenant with a connected repository and a saved workflow.
async fn fixture(pool: PgPool) -> Fixture {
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

    Fixture {
        store,
        auth,
        repository_id: repository.id,
        workflow_id: WorkflowId::from_uuid(workflow_id),
    }
}

impl Fixture {
    async fn enqueue(&self, target_ref: &str) -> WorkItemId {
        let outcome = self
            .store
            .enqueue_work_item(
                &NewWorkItem {
                    tenant_id: self.auth.tenant_id,
                    repository_id: self.repository_id,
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
                    workflow_id: self.workflow_id,
                    verify_command: vec!["true".to_owned()],
                    limits: LimitCeiling::default(),
                    priority: WorkPriority::Normal,
                    initial_status: WorkItemStatus::Queued,
                    triage_required: false,
                    creator: WorkItemCreator::User {
                        user_id: self.auth.user_id,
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
    }

    async fn status_of(&self, id: WorkItemId) -> WorkItemStatus {
        self.store
            .get_work_item(&self.auth, id)
            .await
            .unwrap()
            .status
    }

    async fn until_running(&self, id: WorkItemId) {
        tokio::time::timeout(Duration::from_secs(15), async {
            while self.status_of(id).await != WorkItemStatus::Running {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("work item dispatched");
    }

    fn dispatcher(&self) -> BacklogDispatcher {
        BacklogDispatcher::new(
            self.store.clone(),
            self.store.clone(),
            Some(Arc::new(FakeForge)),
            Arc::new(SystemClock),
        )
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn a_stuck_commit_lookup_does_not_delay_other_work(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let f = fixture(pool).await;

    let stuck = f.enqueue("stuck").await;
    let loop_task = tokio::spawn(
        f.dispatcher()
            .run_until_cancelled(bus.subscribe(), cancel.clone()),
    );
    // Queued one after the other, so the second needs a scan made while the
    // stuck lookup is still in flight.
    let first = f.enqueue("main").await;
    f.until_running(first).await;
    let second = f.enqueue("main").await;
    f.until_running(second).await;
    assert_eq!(f.status_of(stuck).await, WorkItemStatus::Queued);

    loop_task.abort();
    cancel.cancel();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn a_locked_work_item_is_retried_without_a_notification(pool: PgPool) {
    let f = fixture(pool).await;
    let item = f.enqueue("main").await;
    let mut lock = f.store.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM work_items FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();

    let bus = BroadcastEventBus::default();
    let cancel = CancellationToken::new();
    let loop_task = tokio::spawn(
        f.dispatcher()
            .run_until_cancelled(bus.subscribe(), cancel.clone()),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(f.status_of(item).await, WorkItemStatus::Queued);

    lock.rollback().await.unwrap();
    f.until_running(item).await;
    cancel.cancel();
    loop_task.await.unwrap();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn a_locked_schedule_fires_without_a_notification(pool: PgPool) {
    let f = fixture(pool).await;
    let schedule = f
        .store
        .create_schedule(
            &f.auth,
            &ScheduleSpec {
                repository_id: f.repository_id,
                name: "nightly".to_owned(),
                enabled: true,
                cron_expr: "0 3 * * *".to_owned(),
                target_ref: "main".to_owned(),
                prompt: "Do it".to_owned(),
                workflow_id: f.workflow_id,
                verify_command: vec!["true".to_owned()],
                limits: LimitCeiling::default(),
                priority: WorkPriority::Normal,
                overlap_policy: OverlapPolicy::Skip,
                misfire_policy: MisfirePolicy::FireOnce,
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE schedules SET next_fire_at = NOW() - INTERVAL '1 minute'")
        .execute(f.store.pool())
        .await
        .unwrap();
    let mut lock = f.store.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM schedules FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();

    let fired = async || {
        f.store
            .get_schedule(&f.auth, schedule.id)
            .await
            .unwrap()
            .last_fired_at
            .is_some()
    };
    let bus = BroadcastEventBus::default();
    let cancel = CancellationToken::new();
    let scheduler = SchedulerLoop::new(f.store.clone(), Arc::new(SystemClock));
    let loop_task = tokio::spawn(scheduler.run_until_cancelled(bus.subscribe(), cancel.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!fired().await);

    lock.rollback().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !fired().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("schedule fired");
    cancel.cancel();
    loop_task.await.unwrap();
}
