//! `/v1/schedules` lifecycle conformance (issue #146 Phase 3).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use axum::http::Method;
use common::driver::{Call, WORKFLOW, world};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{RepositoryId, ScheduleId};
use factory_core::intake::{DueSchedule, FireOutcome, SchedulePatch, ScheduleStore};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn schedules_api_lifecycle(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let installation = VerifiedInstallation {
        installation_id: 7,
        account_id: 7,
        account_login: "acme".to_owned(),
        account_type: ForgeAccountType::Organization,
    };
    let connection = store
        .insert_connection(&auth, "github.com", &installation, common::fixed_now())
        .await
        .unwrap();
    let repository = NewRepository {
        connection_id: connection.id,
        forge_repository_id: 70,
        owner: "acme".to_owned(),
        name: "app".to_owned(),
        clone_url: "https://github.com/acme/app.git".to_owned(),
        settings: RepositorySettings::default(),
    };
    let repo_id: Uuid = store
        .create_repository(&auth, &repository, common::fixed_now())
        .await
        .unwrap()
        .id
        .as_uuid();

    let send = async |method: Method, uri: &str, body: Option<Value>| {
        let mut call = Call::new(method, uri, &w.admin);
        call.body = body.map(|v| v.to_string());
        call.send(&w.router).await
    };
    let (st, wf) = send(
        Method::POST,
        "/v1/workflows",
        Some(json!({ "workflow_yaml": WORKFLOW })),
    )
    .await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();

    let body = |name: &str, cron: &str| {
        json!({
            "repository_id": repo_id,
            "workflow_id": wf_id,
            "name": name,
            "cron_expr": cron,
            "prompt": "p",
        })
    };

    // Omitting workflow_id is rejected rather than falling back to any default.
    let (st, missing_wf) = send(
        Method::POST,
        "/v1/schedules",
        Some(json!({
            "repository_id": repo_id,
            "name": "missing-wf",
            "cron_expr": "0 3 * * *",
            "prompt": "p",
        })),
    )
    .await;
    assert_eq!(st, 422, "{missing_wf}");

    let (st, nightly) = send(
        Method::POST,
        "/v1/schedules",
        Some(body("nightly", "0 3 * * *")),
    )
    .await;
    assert_eq!(st, 201, "{nightly}");
    assert_eq!(nightly["workflow_id"], json!(wf_id));
    let uri = format!("/v1/schedules/{}", nightly["id"].as_str().unwrap());
    let weekly = body("weekly", "0 3 * * 1");
    assert_eq!(
        send(Method::POST, "/v1/schedules", Some(weekly)).await.0,
        201
    );
    for (request, want) in [
        (body("nightly", "0 3 * * *"), 409),
        (body("never", "0 0 30 2 *"), 422),
    ] {
        let (st, got) = send(Method::POST, "/v1/schedules", Some(request)).await;
        assert_eq!(st, want, "{got}");
    }

    let (st, listed) = send(Method::GET, "/v1/schedules?limit=10", None).await;
    assert_eq!(st, 200, "{listed}");
    assert_eq!(listed["schedules"].as_array().unwrap().len(), 2);
    assert_eq!(
        send(Method::GET, "/v1/schedules?limit=0", None).await.0,
        422
    );
    assert_eq!(send(Method::GET, &uri, None).await.0, 200);

    let (st, patched) = send(
        Method::PATCH,
        &uri,
        Some(json!({ "cron_expr": "0 4 * * *" })),
    )
    .await;
    assert_eq!(st, 200, "{patched}");
    assert_ne!(patched["next_fire_at"], nightly["next_fire_at"]);
    for (patch, want) in [
        (json!({ "name": "weekly" }), 409),
        (json!({ "cron_expr": "nope" }), 422),
    ] {
        let (st, got) = send(Method::PATCH, &uri, Some(patch)).await;
        assert_eq!(st, want, "{got}");
    }
    assert_eq!(send(Method::DELETE, &uri, None).await.0, 204);
}
/// Issue #241: editing someone else's schedule must not let the editor
/// approve the run it fires. The run-defining editor becomes the
/// separation-of-duties block; a name-only edit does not.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn schedule_edit_transfers_sod_block_to_editor(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let installation = VerifiedInstallation {
        installation_id: 7,
        account_id: 7,
        account_login: "acme".to_owned(),
        account_type: ForgeAccountType::Organization,
    };
    let connection = store
        .insert_connection(&auth, "github.com", &installation, common::fixed_now())
        .await
        .unwrap();
    let repository = NewRepository {
        connection_id: connection.id,
        forge_repository_id: 70,
        owner: "acme".to_owned(),
        name: "app".to_owned(),
        clone_url: "https://github.com/acme/app.git".to_owned(),
        settings: RepositorySettings::default(),
    };
    let repo_id: Uuid = store
        .create_repository(&auth, &repository, common::fixed_now())
        .await
        .unwrap()
        .id
        .as_uuid();

    let mut call = Call::new(Method::POST, "/v1/workflows", &w.admin);
    call.body = Some(json!({ "workflow_yaml": WORKFLOW }).to_string());
    let (st, wf) = call.send(&w.router).await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();

    let mut call = Call::new(Method::POST, "/v1/schedules", &w.admin);
    call.body = Some(
        json!({
            "repository_id": repo_id,
            "workflow_id": wf_id,
            "name": "nightly",
            "cron_expr": "0 3 * * *",
            "prompt": "creator's instructions",
        })
        .to_string(),
    );
    let (st, created) = call.send(&w.router).await;
    assert_eq!(st, 201, "{created}");
    let schedule_id = ScheduleId::from_uuid(created["id"].as_str().unwrap().parse().unwrap());

    // A second admin in the same tenant.
    let editor_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(editor_id)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) \
         VALUES ($1, $2, 'admin', $3)",
    )
    .bind(w.admin_tenant)
    .bind(editor_id)
    .bind(common::fixed_now())
    .execute(store.pool())
    .await
    .unwrap();
    let editor = AuthContext {
        user_id: editor_id,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin-b".to_owned(),
    };

    let renamed = store
        .update_schedule(
            &editor,
            schedule_id,
            &SchedulePatch {
                name: Some("renamed".to_owned()),
                ..Default::default()
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    assert_eq!(renamed.last_edited_by_user_id, None);

    let edited = store
        .update_schedule(
            &editor,
            schedule_id,
            &SchedulePatch {
                prompt: Some("editor's instructions".to_owned()),
                ..Default::default()
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    assert_eq!(edited.last_edited_by_user_id, Some(editor_id));
    assert_eq!(edited.sod_blocked_user_id(), Some(editor_id));

    let due = DueSchedule {
        schedule_id,
        tenant_id: w.admin_tenant,
        repository_id: RepositoryId::from_uuid(repo_id),
        scheduled_for: edited.next_fire_at,
    };
    let FireOutcome::Enqueued(item_id) = store
        .fire_schedule(&due, edited.next_fire_at)
        .await
        .unwrap()
    else {
        panic!("expected the firing to enqueue a work item");
    };
    let sod: Option<Uuid> =
        sqlx::query_scalar("SELECT sod_blocked_user_id FROM work_items WHERE id = $1")
            .bind(item_id.as_uuid())
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(sod, Some(editor_id));
}

/// Issue #255: a monthly schedule that cannot fire (archived workflow)
/// keeps its due occurrence and retries it once the workflow is back,
/// instead of silently losing the month.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn failed_schedule_firing_retries_same_occurrence(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let installation = VerifiedInstallation {
        installation_id: 7,
        account_id: 7,
        account_login: "acme".to_owned(),
        account_type: ForgeAccountType::Organization,
    };
    let connection = store
        .insert_connection(&auth, "github.com", &installation, common::fixed_now())
        .await
        .unwrap();
    let repository = NewRepository {
        connection_id: connection.id,
        forge_repository_id: 70,
        owner: "acme".to_owned(),
        name: "app".to_owned(),
        clone_url: "https://github.com/acme/app.git".to_owned(),
        settings: RepositorySettings::default(),
    };
    let repo_id: Uuid = store
        .create_repository(&auth, &repository, common::fixed_now())
        .await
        .unwrap()
        .id
        .as_uuid();

    let mut call = Call::new(Method::POST, "/v1/workflows", &w.admin);
    call.body = Some(json!({ "workflow_yaml": WORKFLOW }).to_string());
    let (st, wf) = call.send(&w.router).await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();

    let mut call = Call::new(Method::POST, "/v1/schedules", &w.admin);
    call.body = Some(
        json!({
            "repository_id": repo_id,
            "workflow_id": wf_id,
            "name": "monthly",
            "cron_expr": "0 0 1 * *",
            "prompt": "p",
        })
        .to_string(),
    );
    let (st, created) = call.send(&w.router).await;
    assert_eq!(st, 201, "{created}");
    let schedule_id = ScheduleId::from_uuid(created["id"].as_str().unwrap().parse().unwrap());
    let scheduled_for: chrono::DateTime<chrono::Utc> =
        created["next_fire_at"].as_str().unwrap().parse().unwrap();
    let due = DueSchedule {
        schedule_id,
        tenant_id: w.admin_tenant,
        repository_id: RepositoryId::from_uuid(repo_id),
        scheduled_for,
    };

    sqlx::query("UPDATE workflows SET archived_at = now() WHERE id = $1")
        .bind(wf_id)
        .execute(store.pool())
        .await
        .unwrap();
    let FireOutcome::Failed { disabled, .. } =
        store.fire_schedule(&due, scheduled_for).await.unwrap()
    else {
        panic!("expected the firing to fail on the archived workflow");
    };
    assert!(!disabled);
    let (next_fire_at, retry_at): (
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as("SELECT next_fire_at, retry_at FROM schedules WHERE id = $1")
        .bind(schedule_id.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(next_fire_at, scheduled_for, "occurrence must not advance");
    assert_eq!(retry_at, Some(scheduled_for + chrono::Duration::minutes(2)));
    let firings: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM schedule_firings WHERE schedule_id = $1")
            .bind(schedule_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(firings, 0, "a retried occurrence is not a firing yet");

    let retry_at = retry_at.unwrap();
    assert_eq!(
        store
            .list_due_schedules(scheduled_for, 10)
            .await
            .unwrap()
            .len(),
        0
    );

    sqlx::query("UPDATE workflows SET archived_at = NULL WHERE id = $1")
        .bind(wf_id)
        .execute(store.pool())
        .await
        .unwrap();
    let FireOutcome::Enqueued(enqueued_id) = store.fire_schedule(&due, retry_at).await.unwrap()
    else {
        panic!("expected the retried occurrence to enqueue");
    };
    let (outcome, recorded_item_id): (String, Option<Uuid>) = sqlx::query_as(
        "SELECT outcome, work_item_id FROM schedule_firings WHERE schedule_id = $1",
    )
    .bind(schedule_id.as_uuid())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(outcome, "enqueued");
    assert_eq!(recorded_item_id, Some(enqueued_id.as_uuid()));

    // Given up at the failure limit, the next occurrence records why.
    let next: (chrono::DateTime<chrono::Utc>,) =
        sqlx::query_as("SELECT next_fire_at FROM schedules WHERE id = $1")
            .bind(schedule_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    sqlx::query("UPDATE schedules SET consecutive_failures = 4 WHERE id = $1")
        .bind(schedule_id.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE workflows SET archived_at = now() WHERE id = $1")
        .bind(wf_id)
        .execute(store.pool())
        .await
        .unwrap();
    let due = DueSchedule {
        scheduled_for: next.0,
        ..due
    };
    let outcome = store.fire_schedule(&due, next.0).await.unwrap();
    let FireOutcome::Failed { disabled, .. } = outcome else {
        panic!("expected the firing to be given up at the failure limit, got {outcome:?}");
    };
    assert!(disabled);
    let outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM schedule_firings WHERE schedule_id = $1 AND scheduled_for = $2",
    )
    .bind(schedule_id.as_uuid())
    .bind(next.0)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(outcome, "failed");
}

async fn make_schedule(
    w: &common::driver::World,
    repo_id: Uuid,
    wf_id: Uuid,
    name: &str,
) -> (ScheduleId, chrono::DateTime<chrono::Utc>) {
    let mut call = Call::new(Method::POST, "/v1/schedules", &w.admin);
    call.body = Some(
        json!({
            "repository_id": repo_id, "workflow_id": wf_id, "name": name,
            "cron_expr": "0 0 * * *", "prompt": "p", "misfire_policy": "skip",
        })
        .to_string(),
    );
    let (st, created) = call.send(&w.router).await;
    assert_eq!(st, 201, "{created}");
    (
        ScheduleId::from_uuid(created["id"].as_str().unwrap().parse().unwrap()),
        created["next_fire_at"].as_str().unwrap().parse().unwrap(),
    )
}

/// Issue #318: a retried firing is not a misfire (failure count and error
/// survive), a firing-row conflict still advances `next_fire_at`, and
/// giving up after downtime resumes after now instead of replaying.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn schedule_fire_retries_conflicts_and_downtime(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let installation = VerifiedInstallation {
        installation_id: 7,
        account_id: 7,
        account_login: "acme".to_owned(),
        account_type: ForgeAccountType::Organization,
    };
    let connection = store
        .insert_connection(&auth, "github.com", &installation, common::fixed_now())
        .await
        .unwrap();
    let repository = NewRepository {
        connection_id: connection.id,
        forge_repository_id: 70,
        owner: "acme".to_owned(),
        name: "app".to_owned(),
        clone_url: "https://github.com/acme/app.git".to_owned(),
        settings: RepositorySettings::default(),
    };
    let repo_id: Uuid = store
        .create_repository(&auth, &repository, common::fixed_now())
        .await
        .unwrap()
        .id
        .as_uuid();
    let mut call = Call::new(Method::POST, "/v1/workflows", &w.admin);
    call.body = Some(json!({ "workflow_yaml": WORKFLOW }).to_string());
    let (st, wf) = call.send(&w.router).await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();

    let (schedule_id, scheduled_for) = make_schedule(&w, repo_id, wf_id, "daily").await;
    let due = DueSchedule {
        schedule_id,
        tenant_id: w.admin_tenant,
        repository_id: RepositoryId::from_uuid(repo_id),
        scheduled_for,
    };
    sqlx::query("UPDATE workflows SET archived_at = now() WHERE id = $1")
        .bind(wf_id)
        .execute(store.pool())
        .await
        .unwrap();
    // Fail at T, T+2m, then at T+6m (past the 5m misfire grace, but a retry).
    let mut at = scheduled_for;
    for _ in 0..3 {
        let FireOutcome::Failed { disabled, .. } = store.fire_schedule(&due, at).await.unwrap()
        else {
            panic!("expected failure, not a misfire skip");
        };
        assert!(!disabled);
        let retry_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT retry_at FROM schedules WHERE id = $1")
                .bind(schedule_id.as_uuid())
                .fetch_one(store.pool())
                .await
                .unwrap();
        at = retry_at.expect("retry scheduled");
    }
    let (failures, last_error): (i32, Option<String>) =
        sqlx::query_as("SELECT consecutive_failures, last_error FROM schedules WHERE id = $1")
            .bind(schedule_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(failures, 3, "retries must keep counting toward disabling");
    assert!(last_error.is_some());
    let skipped: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM schedule_firings WHERE schedule_id = $1 AND outcome = 'skipped_misfire'",
    )
    .bind(schedule_id.as_uuid())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(skipped, 0);

    // Downtime: given up at the limit, next occurrence is after now.
    let now = scheduled_for + chrono::Duration::days(10);
    sqlx::query(
        "UPDATE schedules SET consecutive_failures = 4, next_fire_at = $2, retry_at = $3 WHERE id = $1",
    )
    .bind(schedule_id.as_uuid())
    .bind(scheduled_for)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let FireOutcome::Failed { disabled, .. } = store.fire_schedule(&due, now).await.unwrap() else {
        panic!("expected the firing to be given up at the failure limit");
    };
    assert!(disabled);
    let next_fire_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT next_fire_at FROM schedules WHERE id = $1")
            .bind(schedule_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(next_fire_at > now, "must not replay missed occurrences");

    // Conflict: an existing firing row still advances next_fire_at
    // without enqueueing a duplicate work item (#318, #377).
    sqlx::query("UPDATE workflows SET archived_at = NULL WHERE id = $1")
        .bind(wf_id)
        .execute(store.pool())
        .await
        .unwrap();
    let (conflict_id, conflict_for) = make_schedule(&w, repo_id, wf_id, "daily2").await;
    sqlx::query(
        "INSERT INTO schedule_firings (schedule_id, scheduled_for, tenant_id, outcome, fired_at) \
         VALUES ($1, $2, $3, 'enqueued', $4)",
    )
    .bind(conflict_id.as_uuid())
    .bind(conflict_for)
    .bind(w.admin_tenant)
    .bind(conflict_for)
    .execute(store.pool())
    .await
    .unwrap();
    let conflict_due = DueSchedule {
        schedule_id: conflict_id,
        tenant_id: w.admin_tenant,
        repository_id: RepositoryId::from_uuid(repo_id),
        scheduled_for: conflict_for,
    };
    assert_eq!(
        store
            .fire_schedule(&conflict_due, conflict_for)
            .await
            .unwrap(),
        FireOutcome::NotDue
    );
    let advanced: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT next_fire_at FROM schedules WHERE id = $1")
            .bind(conflict_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(
        advanced > conflict_for,
        "conflict must advance next_fire_at"
    );
    let queued: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM work_items WHERE schedule_id = $1")
            .bind(conflict_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(
        queued, 0,
        "conflict on an already-fired occurrence must not enqueue a work item"
    );
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn patching_one_schedule_limit_preserves_the_others_and_null_clears_one(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 711,
                account_id: 711,
                account_login: "org711".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let repo_id = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 71_100,
                owner: conn.account_login,
                name: "app".to_owned(),
                clone_url: "https://github.com/org711/app.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            common::fixed_now(),
        )
        .await
        .unwrap()
        .id
        .as_uuid();

    let mut call = Call::new(Method::POST, "/v1/workflows", &w.admin);
    call.body = Some(json!({ "workflow_yaml": WORKFLOW }).to_string());
    let (st, wf) = call.send(&w.router).await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();

    let mut create = Call::new(Method::POST, "/v1/schedules", &w.admin);
    create.body = Some(
        json!({
            "repository_id": repo_id,
            "workflow_id": wf_id,
            "name": "budgeted",
            "cron_expr": "0 3 * * *",
            "prompt": "check",
            "limits": {
                "max_cost_micros_usd": 5_000_000,
                "max_transitions": 20,
            },
        })
        .to_string(),
    );
    let (st, created) = create.send(&w.router).await;
    assert_eq!(st, 201, "{created}");
    let schedule_id = created["id"].as_str().unwrap();

    let mut patch_one = Call::new(Method::PATCH, format!("/v1/schedules/{schedule_id}"), &w.admin);
    patch_one.body = Some(json!({ "limits": { "max_transitions": 40 } }).to_string());
    let (st, updated) = patch_one.send(&w.router).await;
    assert_eq!(st, 200, "{updated}");
    assert_eq!(updated["limits"]["max_transitions"], 40);
    assert_eq!(updated["limits"]["max_cost_micros_usd"], 5_000_000);

    let mut clear_one = Call::new(Method::PATCH, format!("/v1/schedules/{schedule_id}"), &w.admin);
    clear_one.body = Some(json!({ "limits": { "max_transitions": null } }).to_string());
    let (st, cleared) = clear_one.send(&w.router).await;
    assert_eq!(st, 200, "{cleared}");
    assert!(cleared["limits"].get("max_transitions").is_none_or(Value::is_null));
    assert_eq!(cleared["limits"]["max_cost_micros_usd"], 5_000_000);
}
