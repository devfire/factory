//! Cursor pagination coverage for every `next_cursor` list endpoint
//! (issue #554, tracker #416): seed `max + 1` rows, walk at the maximum
//! limit following `next_cursor`, and assert no row is skipped or
//! repeated, the total equals the seeded count, and the walk terminates.
//!
//! Cursor-paginated endpoints (from the handlers/OpenAPI spec; limits are
//! the handlers' `validate_limit` maxima):
//! - `GET /v1/work-items` — 200
//! - `GET /v1/intake-rules` — 200
//! - `GET /v1/schedules` — 200
//! - `GET /v1/repositories` — 500 (`MAX_REPOSITORIES_PAGE`)
//! - `GET /v1/runs` — 200
//! - `GET /v1/workflows` — 200
//! - `GET /v1/workflows/{id}/revisions` — 200
//! - `GET /v1/skills` — 200 (`MAX_SKILLS_PAGE_QUERY - 1`)
//! - `GET /v1/tenants/{id}/membership-audit` — 200
//!
//! Other `/v1` list endpoints are NOT cursor-paginated (no `next_cursor`
//! in their DTOs) and are therefore not walked here:
//! `/v1/forge/connections`, `.../available-repositories`,
//! `/v1/runs/{id}/artifacts`, `/v1/runs/{id}/tasks/{id}/logs`,
//! `/v1/runs/{id}/spans` (offset/`after_seq` style), `/v1/llm-providers`,
//! `/v1/mcp-servers`, `/v1/trace-destinations`, memberships, local users,
//! auth tenants, and the workflow LLM/MCP binding lists — they return a
//! single unpaginated (or non-cursor) page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::HashSet;

use axum::http::Method;
use chrono::{Duration, Utc};
use common::driver::{Call, WORKFLOW, world};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{IdempotencyKey, RepositoryId, WorkflowId};
use factory_core::intake::{
    EnqueueOutcome, NewWorkItem, WorkItemCreator, WorkItemStatus, WorkItemStore, WorkPriority,
    WorkSourceKind,
};
use factory_core::model::{
    CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest, LimitCeiling,
    RunLimits, RunTarget, RunWorkflowSource,
};
use factory_core::ports::{RunControlStore, WorkflowStore};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use serde_json::Value;
use sqlx::PgPool;

async fn send(router: &axum::Router, uri: &str, token: &str) -> (u16, Value) {
    Call::new(Method::GET, uri, token).send(router).await
}

/// Walks `base_uri` at `limit` following `next_cursor` until it is absent,
/// returning the stringified `id_field` of every row seen. Asserts the
/// walk terminates, no page exceeds `limit`, and no id repeats.
async fn walk(
    router: &axum::Router,
    token: &str,
    base_uri: &str,
    limit: u32,
    field: &str,
    id_field: &str,
    expected: usize,
) -> Vec<String> {
    let sep = if base_uri.contains('?') { '&' } else { '?' };
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor: Option<String> = None;
    // At most ceil(expected/limit) pages with data, plus the empty tail
    // page guard: bound the loop so a stuck cursor fails instead of
    // spinning forever.
    let max_pages = expected / limit as usize + 3;
    for _ in 0..max_pages {
        let uri = match &cursor {
            Some(c) => {
                format!("{base_uri}{sep}limit={limit}&cursor={c}")
            }
            None => format!("{base_uri}{sep}limit={limit}"),
        };
        let (st, page) = send(router, &uri, token).await;
        assert_eq!(st, 200, "{uri}: {page}");
        let rows = page[field].as_array().unwrap();
        assert!(
            rows.len() <= limit as usize,
            "{uri}: page of {} exceeds limit {limit}",
            rows.len()
        );
        for row in rows {
            let id = row[id_field].to_string();
            assert!(seen.insert(id.clone()), "{uri}: repeated id {id}");
            ids.push(id);
        }
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            assert_eq!(
                ids.len(),
                expected,
                "{base_uri}: walked {} rows, expected {expected}",
                ids.len()
            );
            return ids;
        }
    }
    panic!("{base_uri}: next_cursor never became absent after {max_pages} pages");
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn every_cursor_list_pages_at_max_limit_without_skip_or_repeat(pool: PgPool) {
    let w = world(pool.clone(), |_| {}).await;
    let store = common::pg_store(pool);
    let r = &w.router;
    let auth = AuthContext {
        user_id: w.admin_user,
        tenant_id: w.admin_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let base = common::fixed_now();
    // Distinct timestamps per row: several keysets order by `created_at`,
    // and identical timestamps would not exercise the cursor ordering.
    let at = |i: i64| -> chrono::DateTime<Utc> { base + Duration::seconds(i) };

    // Baseline audit rows (world seeding may already have written some);
    // the final walk must contain exactly these plus the seeded ones.
    let audit_uri = format!("/v1/tenants/{}/membership-audit", w.admin_tenant);
    let audit_baseline = {
        let (st, page) = send(r, &audit_uri, &w.admin).await;
        assert_eq!(st, 200, "{page}");
        page["events"].as_array().unwrap().len()
    };

    // One forge connection, reused for all repositories.
    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 700,
                account_id: 700,
                account_login: "org".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            base,
        )
        .await
        .unwrap();

    // --- repositories: 501 (max 500 + 1) ---
    let mut first_repo = None;
    for i in 0..501_i64 {
        let repo = store
            .create_repository(
                &auth,
                &NewRepository {
                    connection_id: conn.id,
                    forge_repository_id: 700_000 + i,
                    owner: "org".to_owned(),
                    name: format!("repo-{i:04}"),
                    clone_url: format!("https://github.com/org/repo-{i:04}.git"),
                    settings: RepositorySettings {
                        run_access: RunAccess::Members,
                        ..RepositorySettings::default()
                    },
                },
                at(i),
            )
            .await
            .unwrap();
        if first_repo.is_none() {
            first_repo = Some(repo.id.as_uuid());
        }
    }
    let repo_id = first_repo.unwrap();

    // --- workflows: 201 (max 200 + 1), unique names ---
    let mut first_workflow = None;
    for i in 0..201_i64 {
        let name = format!("wf-{i:04}");
        let yaml = WORKFLOW.replace("name: sweep", &format!("name: {name}"));
        let (_, sha) = factory_core::dsl_exec::parse_workflow(&yaml).unwrap();
        let detail = store
            .create_workflow_idempotent(
                &auth,
                &IdempotencyKey::parse(&format!("page-wf-{i}")).unwrap(),
                &CreateWorkflowRequest {
                    name: name.clone(),
                    description: String::new(),
                    workflow_yaml: yaml,
                    workflow_sha256: sha,
                    layout: None,
                },
                at(i),
            )
            .await
            .unwrap()
            .into_inner();
        if first_workflow.is_none() {
            first_workflow = Some(detail.workflow.id.as_uuid());
        }
    }
    let wf_id = first_workflow.unwrap();
    let wf_name = "wf-0000";

    // --- workflow revisions: 200 more on the first workflow (201 total) ---
    let rev_yaml = WORKFLOW.replace("name: sweep", &format!("name: {wf_name}"));
    let (_, rev_sha) = factory_core::dsl_exec::parse_workflow(&rev_yaml).unwrap();
    for rev in 2..=201_u32 {
        store
            .create_workflow_revision_idempotent(
                &auth,
                WorkflowId::from_uuid(wf_id),
                &IdempotencyKey::parse(&format!("page-rev-{rev}")).unwrap(),
                &CreateWorkflowRevisionRequest {
                    name: wf_name.to_owned(),
                    workflow_yaml: rev_yaml.clone(),
                    workflow_sha256: rev_sha.clone(),
                    layout: None,
                    expected_revision: Some(rev - 1),
                },
                at(i64::from(rev)),
            )
            .await
            .unwrap();
    }

    // --- work items: 201 (max 200 + 1) ---
    for i in 0..201_i64 {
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
                    workflow_id: WorkflowId::from_uuid(wf_id),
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
                at(i),
            )
            .await
            .unwrap()
        {
            EnqueueOutcome::Enqueued(_) => {}
            EnqueueOutcome::Deduplicated(_) => panic!("unexpected dedup"),
            EnqueueOutcome::BacklogFull => panic!("unexpected backlog full"),
        }
    }

    // --- intake rules: 201 ---
    // The store caps a tenant at 200 non-archived rules, so the 201st row
    // (needed to reach page 2) is seeded with the same column values the
    // store writes, via one bulk INSERT.
    sqlx::query(
        "INSERT INTO intake_rules (id, tenant_id, repository_id, name, enabled, \
         trigger_kind, filter_json, workflow_id, target_ref, priority, prompt_template, \
         created_by_user_id, created_at, updated_at) \
         SELECT gen_random_uuid(), $1, $2, 'rule-' || lpad(g::text, 4, '0'), true, \
         'github_issue_labeled', \
         '{\"kind\":\"github_issue_labeled\",\"label\":\"factory\"}'::jsonb, $3, 'main', 50, \
         'Do it', $4, $5 + (g || ' seconds')::interval, $5 + (g || ' seconds')::interval \
         FROM generate_series(1, 201) AS g",
    )
    .bind(w.admin_tenant)
    .bind(repo_id)
    .bind(wf_id)
    .bind(w.admin_user)
    .bind(base)
    .execute(store.pool())
    .await
    .unwrap();

    // --- schedules: 201 ---
    // The store caps a tenant at 100 schedules, so rows past the cap are
    // seeded with the same column values the store writes, via bulk INSERT.
    sqlx::query(
        "INSERT INTO schedules (id, tenant_id, repository_id, workflow_id, name, enabled, \
         cron_expr, target_ref, prompt, priority, overlap_policy, misfire_policy, \
         created_by_user_id, created_by_login, next_fire_at, created_at, updated_at) \
         SELECT gen_random_uuid(), $1, $2, $3, 'sched-' || lpad(g::text, 4, '0'), true, \
         '0 3 * * *', 'main', 'Do it', 50, 'skip', 'fire_once', $4, 'admin', \
         $5 + interval '1 day', $5 + (g || ' seconds')::interval, \
         $5 + (g || ' seconds')::interval \
         FROM generate_series(1, 201) AS g",
    )
    .bind(w.admin_tenant)
    .bind(repo_id)
    .bind(wf_id)
    .bind(w.admin_user)
    .bind(base)
    .execute(store.pool())
    .await
    .unwrap();

    // --- runs: 201 ---
    // Seeded before skills: run creation snapshots every tenant skill and
    // refuses tenants past the 64-skill snapshot cap.
    for i in 0..201_i64 {
        store
            .create_run_idempotent(
                &auth,
                &IdempotencyKey::parse(&format!("page-run-{i}")).unwrap(),
                &CreateRunRequest {
                    workflow: RunWorkflowSource::Inline {
                        workflow_name: "sweep".to_owned(),
                        workflow_yaml: WORKFLOW.to_owned(),
                    },
                    target: RunTarget::Url("/tmp/repo".to_owned()),
                    base_commit_sha: factory_core::ids::CommitSha::parse(
                        "abc1234000000000000000000000000000000000",
                    )
                    .unwrap(),
                    prompt: "Do it".to_owned(),
                    verify_command: Vec::new(),
                    limits: RunLimits::default(),
                    llm_provider_ids: Vec::new(),
                    mcp_server_ids: Vec::new(),
                },
                at(i),
            )
            .await
            .unwrap();
    }

    // --- skills: 201 ---
    // The store caps a tenant at 64 skills (run-snapshot cap), so the
    // list fixtures are bulk-inserted (blob + skill rows) after the runs
    // are created; the list query reads only the `skills` rows.
    sqlx::query(
        "INSERT INTO skill_blobs (id, tenant_id, sha256, created_at) \
         SELECT gen_random_uuid(), $1, md5('skill-' || g::text) || md5('blob-' || g::text), \
         $2 + (g || ' seconds')::interval FROM generate_series(1, 201) AS g",
    )
    .bind(w.admin_tenant)
    .bind(base)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO skills (id, tenant_id, name, description, body, blob_id, \
         created_by_user_id, created_at, updated_at) \
         SELECT gen_random_uuid(), $1, 'skill-' || lpad(g::text, 4, '0'), 'Paged skill', \
         'Body.', b.id, $3, $2 + (g || ' seconds')::interval, \
         $2 + (g || ' seconds')::interval \
         FROM generate_series(1, 201) AS g \
         JOIN skill_blobs b ON b.tenant_id = $1 \
         AND b.sha256 = md5('skill-' || g::text) || md5('blob-' || g::text)",
    )
    .bind(w.admin_tenant)
    .bind(base)
    .bind(w.admin_user)
    .execute(store.pool())
    .await
    .unwrap();

    // --- membership audit: 201 direct rows (no store create API) ---
    for i in 0..201_i64 {
        sqlx::query(
            "INSERT INTO tenant_membership_audit_events \
             (tenant_id, actor_user_id, target_user_id, event_type, role, created_at) \
             VALUES ($1, $2, $3, 'membership_granted', 'member', $4)",
        )
        .bind(w.admin_tenant)
        .bind(w.admin_user)
        .bind(w.admin_user)
        .bind(at(i))
        .execute(store.pool())
        .await
        .unwrap();
    }

    // --- walks: each asserts total == seeded, no skip/repeat, terminates ---
    let revisions_uri = format!("/v1/workflows/{wf_id}/revisions");
    let cases: Vec<(&str, u32, &str, &str, usize)> = vec![
        (
            "/v1/work-items?status=succeeded",
            200,
            "work_items",
            "id",
            201,
        ),
        ("/v1/intake-rules", 200, "rules", "id", 201),
        ("/v1/schedules", 200, "schedules", "id", 201),
        ("/v1/repositories", 500, "repositories", "id", 501),
        ("/v1/runs", 200, "runs", "id", 201),
        ("/v1/workflows", 200, "workflows", "id", 201),
        (&revisions_uri, 200, "revisions", "revision", 201),
        ("/v1/skills", 200, "skills", "id", 201),
        (&audit_uri, 200, "events", "id", audit_baseline + 201),
    ];
    for (uri, limit, field, id_field, expected) in cases {
        let ids = walk(r, &w.admin, uri, limit, field, id_field, expected).await;
        assert_eq!(ids.len(), expected, "{uri}");
    }
}
