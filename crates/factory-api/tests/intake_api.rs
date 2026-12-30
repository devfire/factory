//! Conformance and core contract tests for `/v1/work-items` and
//! `/v1/intake-rules` (issue #146 Phase 1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use axum::http::Method;
use common::driver::{Call, WORKFLOW, world};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::RepositoryId;
use factory_core::intake::{
    EnqueueOutcome, NewWorkItem, WorkItemCreator, WorkItemStatus, WorkItemStore, WorkPriority,
    WorkSourceKind,
};
use factory_core::model::LimitCeiling;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_store_pg::PgStore;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_repo(
    store: &PgStore,
    tenant_id: Uuid,
    user_id: Uuid,
    install_id: i64,
    run_access: RunAccess,
) -> Uuid {
    let auth = AuthContext {
        user_id,
        tenant_id,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: install_id,
                account_id: install_id,
                account_login: format!("org{install_id}"),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: install_id * 100,
                owner: conn.account_login,
                name: "app".to_owned(),
                clone_url: format!("https://github.com/org{install_id}/app.git"),
                settings: RepositorySettings {
                    run_access,
                    ..RepositorySettings::default()
                },
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    repo.id.as_uuid()
}

async fn send(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut call = Call::new(method, uri, token);
    call.body = body.map(|v| v.to_string());
    call.send(router).await
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn work_items_and_intake_rules_api_conformance(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let r = &w.router;

    // Active workflow + archived workflow.
    let (st, wf) = send(
        r,
        Method::POST,
        "/v1/workflows",
        &w.admin,
        Some(json!({ "workflow_yaml": WORKFLOW })),
    )
    .await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();

    let (st, arch) = send(
        r,
        Method::POST,
        "/v1/workflows",
        &w.admin,
        Some(json!({ "workflow_yaml": WORKFLOW.replace("name: sweep", "name: arch") })),
    )
    .await;
    assert_eq!(st, 201, "{arch}");
    let arch_id: Uuid = arch["workflow"]["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        send(
            r,
            Method::DELETE,
            &format!("/v1/workflows/{arch_id}"),
            &w.admin,
            None
        )
        .await
        .0,
        204
    );

    // Repo + max_concurrent_runs validation.
    let repo_id = seed_repo(
        &store,
        w.admin_tenant,
        w.admin_user,
        501,
        RunAccess::Members,
    )
    .await;
    let (st, updated_repo) = send(
        r,
        Method::PATCH,
        &format!("/v1/repositories/{repo_id}"),
        &w.admin,
        Some(json!({ "max_concurrent_runs": 4 })),
    )
    .await;
    assert_eq!(st, 200, "{updated_repo}");
    assert_eq!(updated_repo["max_concurrent_runs"], 4);
    assert_eq!(
        send(
            r,
            Method::PATCH,
            &format!("/v1/repositories/{repo_id}"),
            &w.admin,
            Some(json!({ "max_concurrent_runs": 0 }))
        )
        .await
        .0,
        422
    );

    // Work items: 201, 200 dedup, 409 archived workflow, 422 blank title, list/get, patch, cancel, retry.
    let payload = json!({
        "repository_id": repo_id, "workflow_id": wf_id,
        "title": "Fix flaky job", "prompt": "Investigate and fix",
        "priority": "high", "external_dedup_key": "manual:flaky-1",
    });
    let (st, created) = send(
        r,
        Method::POST,
        "/v1/work-items",
        &w.admin,
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st, 201, "{created}");
    assert_eq!(created["prompt"], "Investigate and fix");
    assert_eq!(created["body"], "");
    let item_id = created["id"].as_str().unwrap().to_owned();

    let (st, deduped) = send(r, Method::POST, "/v1/work-items", &w.admin, Some(payload)).await;
    assert_eq!(st, 200, "{deduped}");
    assert_eq!(deduped["id"], item_id);

    // Reserved trigger namespaces (#317 §5): a manual item must not squat on
    // the `gh:issue:`/`schedule:` dedup keys or it blocks the real trigger.
    for key in [
        "gh:issue:42",
        "schedule:123e4567-e89b-12d3-a456-426614174000",
    ] {
        let (st, refused) = send(
            r,
            Method::POST,
            "/v1/work-items",
            &w.admin,
            Some(json!({
                "repository_id": repo_id, "workflow_id": wf_id,
                "title": "Squatter", "prompt": "Run", "external_dedup_key": key,
            })),
        )
        .await;
        assert_eq!(st, 422, "{key}: {refused}");
    }

    assert_eq!(
        send(
            r,
            Method::POST,
            "/v1/work-items",
            &w.admin,
            Some(json!({
                "repository_id": repo_id, "workflow_id": arch_id, "title": "Valid", "prompt": "Run",
            }))
        )
        .await
        .0,
        409
    );
    // A blank title is derived from the prompt by the service, not rejected.
    let (st, derived) = send(
        r,
        Method::POST,
        "/v1/work-items",
        &w.admin,
        Some(json!({
            "repository_id": repo_id, "workflow_id": wf_id, "title": "   ", "prompt": "Run",
        })),
    )
    .await;
    assert_eq!(st, 201, "{derived}");
    assert_eq!(derived["title"], "Run");
    // Control characters in the title are rejected by the service.
    assert_eq!(
        send(
            r,
            Method::POST,
            "/v1/work-items",
            &w.admin,
            Some(json!({
                "repository_id": repo_id, "workflow_id": wf_id,
                "title": "bad\u{1b}title", "prompt": "Run",
            }))
        )
        .await
        .0,
        422
    );

    let (st, listed) = send(
        r,
        Method::GET,
        "/v1/work-items?status=queued&priority=high&limit=10",
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{listed}");
    assert_eq!(listed["work_items"].as_array().unwrap().len(), 1);
    assert_eq!(
        send(r, Method::GET, "/v1/work-items?limit=0", &w.admin, None)
            .await
            .0,
        422
    );
    assert_eq!(
        send(
            r,
            Method::GET,
            &format!("/v1/work-items/{item_id}"),
            &w.admin,
            None
        )
        .await
        .0,
        200
    );

    let (st, patched) = send(
        r,
        Method::PATCH,
        &format!("/v1/work-items/{item_id}"),
        &w.admin,
        Some(json!({ "priority": "urgent" })),
    )
    .await;
    assert_eq!(st, 200, "{patched}");
    assert_eq!(patched["priority"], "urgent");

    assert_eq!(
        send(
            r,
            Method::POST,
            &format!("/v1/work-items/{item_id}/retry"),
            &w.admin,
            None
        )
        .await
        .0,
        409
    );
    let (st, cancelled) = send(
        r,
        Method::POST,
        &format!("/v1/work-items/{item_id}/cancel"),
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{cancelled}");
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(
        send(
            r,
            Method::POST,
            &format!("/v1/work-items/{item_id}/cancel"),
            &w.admin,
            None
        )
        .await
        .0,
        409
    );
    let (st, retried) = send(
        r,
        Method::POST,
        &format!("/v1/work-items/{item_id}/retry"),
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{retried}");
    assert_eq!(retried["status"], "queued");

    // Repo run_access=Admins blocks regular member with 403 on all mutations.
    let org_admin = AuthContext {
        user_id: w.member_user,
        tenant_id: w.member_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let (_, org_wf_sha) = factory_core::dsl_exec::parse_workflow(WORKFLOW).unwrap();
    let org_wf = factory_core::ports::WorkflowStore::create_workflow_idempotent(
        store.as_ref(),
        &org_admin,
        &factory_core::ids::IdempotencyKey::parse("org-wf").unwrap(),
        &factory_core::model::CreateWorkflowRequest {
            name: "sweep".to_owned(),
            description: String::new(),
            workflow_yaml: WORKFLOW.to_owned(),
            workflow_sha256: org_wf_sha,
            layout: None,
        },
        common::fixed_now(),
    )
    .await
    .unwrap()
    .into_inner();
    let org_wf_id: Uuid = org_wf.workflow.id.as_uuid();

    let org_repo_id = seed_repo(
        &store,
        w.member_tenant,
        w.member_user,
        502,
        RunAccess::Admins,
    )
    .await;
    let org_item_id = match store
        .enqueue_work_item(
            &NewWorkItem {
                tenant_id: w.member_tenant,
                repository_id: RepositoryId::from_uuid(org_repo_id),
                rule_id: None,
                schedule_id: None,
                source_id: None,
                source_kind: WorkSourceKind::Manual,
                external_dedup_key: None,
                external_id: None,
                external_url: None,
                external_issue_number: None,
                trigger_comment_id: None,
                title: "Org item".to_owned(),
                body: String::new(),
                prompt: "Do it".to_owned(),
                target_ref: "main".to_owned(),
                workflow_id: factory_core::ids::WorkflowId::from_uuid(org_wf_id),
                verify_command: Vec::new(),
                limits: LimitCeiling::default(),
                priority: WorkPriority::Normal,
                initial_status: WorkItemStatus::Queued,
                triage_required: false,
                creator: WorkItemCreator::User {
                    user_id: w.member_user,
                    login: "mallory".to_owned(),
                },
            },
            common::fixed_now(),
        )
        .await
        .unwrap()
    {
        EnqueueOutcome::Enqueued(item) => item.id,
        EnqueueOutcome::Deduplicated(id) => id,
        EnqueueOutcome::BacklogFull => panic!("unexpected backlog full"),
    };
    assert_eq!(
        send(
            r,
            Method::POST,
            "/v1/work-items",
            &w.member,
            Some(json!({
                "repository_id": org_repo_id,
                "workflow_id": org_wf_id,
                "title": "Blocked",
                "prompt": "Blocked",
            }))
        )
        .await
        .0,
        403
    );
    for (method, uri, body) in [
        (
            Method::PATCH,
            format!("/v1/work-items/{org_item_id}"),
            Some(json!({ "priority": "low" })),
        ),
        (
            Method::POST,
            format!("/v1/work-items/{org_item_id}/cancel"),
            None,
        ),
        (
            Method::POST,
            format!("/v1/work-items/{org_item_id}/retry"),
            None,
        ),
    ] {
        assert_eq!(send(r, method, &uri, &w.member, body).await.0, 403, "{uri}");
    }

    // Intake rules: 201, 409 dup, 422 invalid, list/get, patch (200/409/422), delete (204).
    let rule_body = json!({
        "name": "bug-triage", "repository_id": repo_id, "workflow_id": wf_id,
        "filter": { "kind": "github_issue_labeled", "label": "factory" }, "priority": "high",
    });
    let (st, rule) = send(
        r,
        Method::POST,
        "/v1/intake-rules",
        &w.admin,
        Some(rule_body.clone()),
    )
    .await;
    assert_eq!(st, 201, "{rule}");
    let rule_id = rule["id"].as_str().unwrap().to_owned();
    assert_eq!(
        send(
            r,
            Method::POST,
            "/v1/intake-rules",
            &w.admin,
            Some(rule_body)
        )
        .await
        .0,
        409
    );
    assert_eq!(
        send(
            r,
            Method::POST,
            "/v1/intake-rules",
            &w.admin,
            Some(json!({
                "name": "   ", "repository_id": repo_id, "workflow_id": wf_id,
                "filter": { "kind": "github_issue_labeled", "label": "factory" },
            }))
        )
        .await
        .0,
        422
    );
    assert_eq!(
        send(
            r,
            Method::POST,
            "/v1/intake-rules",
            &w.admin,
            Some(json!({
                "name": "other-rule", "repository_id": repo_id, "workflow_id": wf_id,
                "filter": { "kind": "github_issue_assigned" },
            }))
        )
        .await
        .0,
        201
    );

    let (st, rules) = send(r, Method::GET, "/v1/intake-rules?limit=10", &w.admin, None).await;
    assert_eq!(st, 200, "{rules}");
    assert_eq!(rules["rules"].as_array().unwrap().len(), 2);
    assert_eq!(
        send(r, Method::GET, "/v1/intake-rules?limit=0", &w.admin, None)
            .await
            .0,
        422
    );
    assert_eq!(
        send(
            r,
            Method::GET,
            &format!("/v1/intake-rules/{rule_id}"),
            &w.admin,
            None
        )
        .await
        .0,
        200
    );

    let (st, patched) = send(
        r,
        Method::PATCH,
        &format!("/v1/intake-rules/{rule_id}"),
        &w.admin,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, 200, "{patched}");
    assert_eq!(patched["enabled"], false);
    assert_eq!(
        send(
            r,
            Method::PATCH,
            &format!("/v1/intake-rules/{rule_id}"),
            &w.admin,
            Some(json!({ "name": "other-rule" }))
        )
        .await
        .0,
        409
    );
    assert_eq!(
        send(
            r,
            Method::PATCH,
            &format!("/v1/intake-rules/{rule_id}"),
            &w.admin,
            Some(json!({ "name": "  " }))
        )
        .await
        .0,
        422
    );
    assert_eq!(
        send(
            r,
            Method::DELETE,
            &format!("/v1/intake-rules/{rule_id}"),
            &w.admin,
            None
        )
        .await
        .0,
        204
    );
}

/// #251: list pages past the limit via `next_cursor`, several statuses can
/// be filtered at once, and finished urgent items do not hide queued work.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn work_items_pagination_and_finished_items_do_not_hide_backlog(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let r = &w.router;

    let (st, wf) = send(
        r,
        Method::POST,
        "/v1/workflows",
        &w.admin,
        Some(json!({ "workflow_yaml": WORKFLOW })),
    )
    .await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();
    let repo_id = seed_repo(
        &store,
        w.admin_tenant,
        w.admin_user,
        601,
        RunAccess::Members,
    )
    .await;

    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let mut queued_id = None;
    for (title, priority, status) in [
        (
            "done urgent",
            WorkPriority::Urgent,
            WorkItemStatus::Succeeded,
        ),
        (
            "done urgent 2",
            WorkPriority::Urgent,
            WorkItemStatus::Succeeded,
        ),
        (
            "queued normal",
            WorkPriority::Normal,
            WorkItemStatus::Queued,
        ),
    ] {
        match store
            .enqueue_work_item(
                &NewWorkItem {
                    tenant_id: w.admin_tenant,
                    repository_id: RepositoryId::from_uuid(repo_id),
                    rule_id: None,
                    schedule_id: None,
                    source_id: None,
                    source_kind: WorkSourceKind::Manual,
                    external_dedup_key: None,
                    external_id: None,
                    external_url: None,
                    external_issue_number: None,
                    trigger_comment_id: None,
                    title: title.to_owned(),
                    body: String::new(),
                    prompt: "Do it".to_owned(),
                    target_ref: "main".to_owned(),
                    workflow_id: factory_core::ids::WorkflowId::from_uuid(wf_id),
                    verify_command: Vec::new(),
                    limits: LimitCeiling::default(),
                    priority,
                    initial_status: status,
                    triage_required: false,
                    creator: WorkItemCreator::User {
                        user_id: w.admin_user,
                        login: "admin".to_owned(),
                    },
                },
                common::fixed_now(),
            )
            .await
            .unwrap()
        {
            EnqueueOutcome::Enqueued(item) => {
                if status == WorkItemStatus::Queued {
                    queued_id = Some(item.id.as_uuid().to_string());
                }
            }
            EnqueueOutcome::Deduplicated(_) => panic!("unexpected dedup"),
            EnqueueOutcome::BacklogFull => panic!("unexpected backlog full"),
        }
    }
    let _ = &auth;

    // Page through more rows than the limit.
    let (st, page1) = send(
        r,
        Method::GET,
        "/v1/work-items?status=queued,succeeded&limit=2",
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{page1}");
    assert_eq!(page1["work_items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().unwrap().to_owned();
    let (st, page2) = send(
        r,
        Method::GET,
        &format!("/v1/work-items?status=queued,succeeded&limit=2&cursor={cursor}"),
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{page2}");
    assert_eq!(page2["work_items"].as_array().unwrap().len(), 1);
    assert!(page2["next_cursor"].is_null());
    let mut ids: Vec<&str> = page1["work_items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2["work_items"].as_array().unwrap().iter())
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "pages cover every row exactly once");

    // The queued item is not hidden behind the finished urgent ones.
    let (st, active) = send(
        r,
        Method::GET,
        "/v1/work-items?status=queued&limit=10",
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{active}");
    let active = active["work_items"].as_array().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["id"], queued_id.as_deref().unwrap());

    // An invalid cursor is a 422, not a silent first page.
    assert_eq!(
        send(
            r,
            Method::GET,
            "/v1/work-items?cursor=bogus",
            &w.admin,
            None
        )
        .await
        .0,
        422
    );
}

/// #279: at the maximum limit the `limit + 1` probe must still find the
/// next page instead of swallowing it in the store clamp.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn work_items_max_limit_pages_past_200_items(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let r = &w.router;

    let (st, wf) = send(
        r,
        Method::POST,
        "/v1/workflows",
        &w.admin,
        Some(json!({ "workflow_yaml": WORKFLOW })),
    )
    .await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();
    let repo_id = seed_repo(
        &store,
        w.admin_tenant,
        w.admin_user,
        602,
        RunAccess::Members,
    )
    .await;

    for i in 0..201 {
        match store
            .enqueue_work_item(
                &NewWorkItem {
                    tenant_id: w.admin_tenant,
                    repository_id: RepositoryId::from_uuid(repo_id),
                    rule_id: None,
                    schedule_id: None,
                    source_id: None,
                    source_kind: WorkSourceKind::Manual,
                    external_dedup_key: None,
                    external_id: None,
                    external_url: None,
                    external_issue_number: None,
                    trigger_comment_id: None,
                    title: format!("item {i}"),
                    body: String::new(),
                    prompt: "Do it".to_owned(),
                    target_ref: "main".to_owned(),
                    workflow_id: factory_core::ids::WorkflowId::from_uuid(wf_id),
                    verify_command: Vec::new(),
                    limits: LimitCeiling::default(),
                    priority: WorkPriority::Normal,
                    initial_status: WorkItemStatus::Succeeded,
                    triage_required: false,
                    creator: WorkItemCreator::User {
                        user_id: w.admin_user,
                        login: "admin".to_owned(),
                    },
                },
                common::fixed_now(),
            )
            .await
            .unwrap()
        {
            EnqueueOutcome::Enqueued(_) => {}
            EnqueueOutcome::Deduplicated(_) => panic!("unexpected dedup"),
            EnqueueOutcome::BacklogFull => panic!("unexpected backlog full"),
        }
    }

    let (st, page1) = send(
        r,
        Method::GET,
        "/v1/work-items?status=succeeded&limit=200",
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{page1}");
    assert_eq!(page1["work_items"].as_array().unwrap().len(), 200);
    let cursor = page1["next_cursor"].as_str().unwrap().to_owned();
    let (st, page2) = send(
        r,
        Method::GET,
        &format!("/v1/work-items?status=succeeded&limit=200&cursor={cursor}"),
        &w.admin,
        None,
    )
    .await;
    assert_eq!(st, 200, "{page2}");
    assert_eq!(page2["work_items"].as_array().unwrap().len(), 1);
    assert!(page2["next_cursor"].is_null());
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn patching_one_intake_rule_limit_preserves_the_others_and_null_clears_one(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let r = &w.router;

    let (st, wf) = send(
        r,
        Method::POST,
        "/v1/workflows",
        &w.admin,
        Some(json!({ "workflow_yaml": WORKFLOW })),
    )
    .await;
    assert_eq!(st, 201, "{wf}");
    let wf_id: Uuid = wf["workflow"]["id"].as_str().unwrap().parse().unwrap();
    let repo_id = seed_repo(
        &store,
        w.admin_tenant,
        w.admin_user,
        603,
        RunAccess::Members,
    )
    .await;

    let (st, created) = send(
        r,
        Method::POST,
        "/v1/intake-rules",
        &w.admin,
        Some(json!({
            "repository_id": repo_id,
            "name": "budgeted-rule",
            "filter": { "kind": "github_issue_labeled", "label": "factory" },
            "workflow_id": wf_id,
            "limits": {
                "max_cost_micros_usd": 5_000_000,
                "max_transitions": 20,
            },
        })),
    )
    .await;
    assert_eq!(st, 201, "{created}");
    let rule_id = created["id"].as_str().unwrap();

    let (st, updated) = send(
        r,
        Method::PATCH,
        &format!("/v1/intake-rules/{rule_id}"),
        &w.admin,
        Some(json!({ "limits": { "max_transitions": 40 } })),
    )
    .await;
    assert_eq!(st, 200, "{updated}");
    assert_eq!(updated["limits"]["max_transitions"], 40);
    assert_eq!(updated["limits"]["max_cost_micros_usd"], 5_000_000);

    let (st, cleared) = send(
        r,
        Method::PATCH,
        &format!("/v1/intake-rules/{rule_id}"),
        &w.admin,
        Some(json!({ "limits": { "max_transitions": null } })),
    )
    .await;
    assert_eq!(st, 200, "{cleared}");
    assert!(
        cleared["limits"]
            .get("max_transitions")
            .is_none_or(Value::is_null)
    );
    assert_eq!(cleared["limits"]["max_cost_micros_usd"], 5_000_000);
}
