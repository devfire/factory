//! Regression tests for retry preconditions (#250, #385): retrying a work
//! item must obey the same preconditions as enqueue — the per-tenant
//! active-item cap, a live repository, a non-archived workflow, and a
//! live creating rule/schedule — and must not keep the failed run linked.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{DateTime, TimeZone, Utc};
use factory_core::error::IntakeStoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, WorkItemId};
use factory_core::intake::{
    IntakeRuleStore, MAX_ACTIVE_WORK_ITEMS_PER_TENANT, NewIntakeRule, TriggerFilter, WorkItemStore,
    WorkPriority,
};
use factory_core::model::{CreateWorkflowRequest, LimitCeiling};
use factory_core::ports::WorkflowStore;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use uuid::Uuid;

mod common;

use common::test_auth;

const WORKFLOW: &str =
    "version: \"1\"\nname: sweep\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

struct Setup {
    store: PgStore,
    auth: AuthContext,
    repo_id: Uuid,
    workflow_id: Uuid,
    now: DateTime<Utc>,
}

async fn setup(pool: PgPool) -> Setup {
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

    Setup {
        store,
        auth,
        repo_id: repo.id.as_uuid(),
        workflow_id: workflow.id.as_uuid(),
        now,
    }
}

/// Inserts a failed work item.
async fn insert_failed_item(s: &Setup, rule_id: Option<Uuid>, run_id: Option<Uuid>) -> Uuid {
    let item_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, rule_id, source_kind, title, body, \
         prompt, workflow_id, status, creator_kind, requested_by_user_id, requested_by_login, \
         run_id, next_dispatch_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, 'manual', 't', 'b', 'p', $5, 'failed', \
         'user', $6, 'alice', $7, $8, $8, $8)",
    )
    .bind(item_id)
    .bind(s.auth.tenant_id)
    .bind(s.repo_id)
    .bind(rule_id)
    .bind(s.workflow_id)
    .bind(s.auth.user_id)
    .bind(run_id)
    .bind(s.now)
    .execute(s.store.pool())
    .await
    .unwrap();
    item_id
}

#[sqlx::test(migrations = "./migrations")]
async fn retry_respects_cap_and_live_repo_and_workflow(pool: PgPool) {
    let s = setup(pool).await;
    let now = s.now;

    // One failed item to retry, plus enough queued items to fill the cap.
    let item_id = insert_failed_item(&s, None, None).await;
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, source_kind, title, body, prompt, \
         workflow_id, status, creator_kind, requested_by_user_id, requested_by_login, \
         next_dispatch_at, created_at, updated_at) \
         SELECT gen_random_uuid(), $1, $2, 'manual', 't', 'b', 'p', $3, 'queued', \
         'user', $4, 'alice', $5, $5, $5 \
         FROM generate_series(1, $6)",
    )
    .bind(s.auth.tenant_id)
    .bind(s.repo_id)
    .bind(s.workflow_id)
    .bind(s.auth.user_id)
    .bind(now)
    .bind(i64::try_from(MAX_ACTIVE_WORK_ITEMS_PER_TENANT).unwrap())
    .execute(s.store.pool())
    .await
    .unwrap();

    // At the cap, retry is refused like enqueue.
    let err = s
        .store
        .retry_work_item(&s.auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::WorkItemConflict { .. }),
        "expected cap conflict, got {err:?}"
    );

    // An archived workflow refuses the retry.
    s.store
        .archive_workflow(
            &s.auth,
            factory_core::ids::WorkflowId::from_uuid(s.workflow_id),
            now,
        )
        .await
        .unwrap();
    let err = s
        .store
        .retry_work_item(&s.auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::WorkflowArchived(_)),
        "expected archived workflow, got {err:?}"
    );

    // An archived repository refuses the retry.
    s.store
        .archive_repository(
            &s.auth,
            factory_core::ids::RepositoryId::from_uuid(s.repo_id),
            now,
        )
        .await
        .unwrap();
    let err = s
        .store
        .retry_work_item(&s.auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::RepositoryNotFound(_)),
        "expected archived repository, got {err:?}"
    );
}

/// #461: dispatch fails every item whose rule is disabled/archived, so an
/// accepted retry of such an item could never run. Refuse it up front.
#[sqlx::test(migrations = "./migrations")]
async fn retry_refused_when_rule_archived(pool: PgPool) {
    let s = setup(pool).await;
    let now = s.now;
    let rule = s
        .store
        .create_intake_rule(
            &s.auth,
            &NewIntakeRule {
                repository_id: factory_core::ids::RepositoryId::from_uuid(s.repo_id),
                name: "rule".to_owned(),
                enabled: true,
                filter: TriggerFilter::GithubIssueLabeled {
                    label: "factory".to_owned(),
                },
                workflow_id: factory_core::ids::WorkflowId::from_uuid(s.workflow_id),
                target_ref: "HEAD".to_owned(),
                priority: WorkPriority::Normal,
                prompt_template: String::new(),
                verify_command: Vec::new(),
                limits: LimitCeiling::default(),
                triage_config_json: serde_json::json!({"mode": "none"}),
            },
            now,
        )
        .await
        .unwrap();
    let item_id = insert_failed_item(&s, Some(rule.id.as_uuid()), None).await;

    s.store
        .archive_intake_rule(&s.auth, rule.id, now)
        .await
        .unwrap();

    let err = s
        .store
        .retry_work_item(&s.auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &err,
            IntakeStoreError::WorkItemConflict { reason } if reason.contains("intake rule")
        ),
        "expected archived-rule conflict, got {err:?}"
    );
}

/// #462: retry must clear `run_id`, or the status comment (joined through
/// `run_id`) and the detail page keep showing the failed run and its PR.
#[sqlx::test(migrations = "./migrations")]
async fn retry_clears_run_id(pool: PgPool) {
    let s = setup(pool).await;
    let now = s.now;
    let run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflow_runs (tenant_id, created_by_user_id, id, workflow_name, \
         workflow_yaml, workflow_sha256, repo_url, base_commit_sha, prompt, status, \
         limits_json, created_at, updated_at, wall_clock_deadline_at, requested_by, \
         change_request_url, repository_id) \
         VALUES ($1, $2, $3, 'sweep', $4, 'sha', 'https://github.com/acme/app.git', 'abc', \
         'p', 'failed', '{}', $5, $5, $5, 'alice', \
         'https://github.com/acme/app/pull/7', $6)",
    )
    .bind(s.auth.tenant_id)
    .bind(s.auth.user_id)
    .bind(run_id)
    .bind(WORKFLOW)
    .bind(now)
    .bind(s.repo_id)
    .execute(s.store.pool())
    .await
    .unwrap();
    let item_id = insert_failed_item(&s, None, Some(run_id)).await;

    let retried = s
        .store
        .retry_work_item(&s.auth, WorkItemId::from_uuid(item_id), now)
        .await
        .unwrap();
    assert!(
        retried.run_id.is_none(),
        "retry must clear run_id, got {:?}",
        retried.run_id
    );
    let stored = s
        .store
        .get_work_item(&s.auth, WorkItemId::from_uuid(item_id))
        .await
        .unwrap();
    assert!(stored.run_id.is_none());
}

/// #463: an enqueue that inserted but not committed is invisible to the
/// retry's NOT EXISTS check; the UPDATE then hits the partial unique
/// index with 23505. Map it to the documented conflict, not a 500.
#[sqlx::test(migrations = "./migrations")]
async fn retry_conflicts_when_duplicate_enqueued_concurrently(pool: PgPool) {
    let s = setup(pool).await;
    let now = s.now;
    let item_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, source_kind, \
         external_dedup_key, title, body, prompt, workflow_id, status, creator_kind, \
         requested_by_user_id, requested_by_login, next_dispatch_at, created_at, updated_at) \
         VALUES ($1, $2, $3, 'manual', 'issue:42', 't', 'b', 'p', $4, 'failed', \
         'user', $5, 'alice', $6, $6, $6)",
    )
    .bind(item_id)
    .bind(s.auth.tenant_id)
    .bind(s.repo_id)
    .bind(s.workflow_id)
    .bind(s.auth.user_id)
    .bind(now)
    .execute(s.store.pool())
    .await
    .unwrap();

    // Uncommitted active duplicate: invisible to the retry's NOT EXISTS.
    let mut tx = s.store.pool().begin().await.unwrap();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, source_kind, \
         external_dedup_key, title, body, prompt, workflow_id, status, creator_kind, \
         requested_by_user_id, requested_by_login, next_dispatch_at, created_at, updated_at) \
         VALUES (gen_random_uuid(), $1, $2, 'manual', 'issue:42', 't', 'b', 'p', $3, 'queued', \
         'user', $4, 'alice', $5, $5, $5)",
    )
    .bind(s.auth.tenant_id)
    .bind(s.repo_id)
    .bind(s.workflow_id)
    .bind(s.auth.user_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .unwrap();

    let store = s.store.clone();
    let auth = s.auth.clone();
    let retry = tokio::spawn(async move {
        store
            .retry_work_item(&auth, WorkItemId::from_uuid(item_id), now)
            .await
    });
    // Let the retry reach its UPDATE and block on the uncommitted insert.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    tx.commit().await.unwrap();

    let err = retry.await.unwrap().unwrap_err();
    assert!(
        matches!(err, IntakeStoreError::WorkItemConflict { .. }),
        "expected dedup conflict, got {err:?}"
    );
}
