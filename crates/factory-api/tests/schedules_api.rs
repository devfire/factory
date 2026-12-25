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
    let schedule_id =
        ScheduleId::from_uuid(created["id"].as_str().unwrap().parse().unwrap());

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

