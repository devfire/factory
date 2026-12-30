//! Drives each documented operation into the outcomes the other suites do not
//! reach: every refusal, storage failure, overload and timeout, plus the
//! success and domain-error paths without a scenario elsewhere. Responses are
//! checked by the conforming router; the statuses asserted here keep each
//! request honest about what it provokes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use axum::Router;
use axum::http::Method;
use common::conformance::Spec;
use common::driver::{Call, call, documents, valid_body, world};
use factory_api::middleware::LoginRateLimiter;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::TraceDestinationId;
use factory_core::ids::{IdempotencyKey, McpServerId, RepositoryId, WorkflowId};
use factory_core::intake::{
    EnqueueOutcome, IntakeRuleStore, MisfirePolicy, NewIntakeRule, NewWorkItem, OverlapPolicy,
    ScheduleSpec, ScheduleStore, TriggerFilter, WorkItemCreator, WorkItemStatus, WorkItemStore,
    WorkPriority, WorkSourceKind,
};
use factory_core::llm_provider::{LlmProviderKind, LlmProviderStore, NewLlmProviderConnection};
use factory_core::mcp::{
    McpAdminStore, McpAuthMode, McpEndpointUrl, McpServerName, McpTransport, NewMcpServer,
};
use factory_core::model::{CreateWorkflowRequest, LimitCeiling};
use factory_core::ports::{SkillStore, WorkflowStore};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_core::skill::CreateSkillRequest;
use factory_core::trace::{NewTraceDestination, OtlpEndpoint, TraceDestinationStore};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// Refusals that only an existing resource provokes; the scenarios cover them.
const NEEDS_A_RESOURCE: [(&str, u16); 10] = [
    // Only a `workflow_id` filter names something that can be missing.
    ("stream_runs", 404),
    ("switch_tenant", 403),
    ("resolve_repository_ref", 403),
    ("create_run", 403),
    ("decide_approval", 403),
    ("cancel_run", 403),
    ("create_work_item", 403),
    ("update_work_item", 403),
    ("cancel_work_item", 403),
    ("retry_work_item", 403),
];

/// One object of each path-addressable kind, owned by the member tenant:
/// the 404 sweep cases address these ids as the admin tenant, so a
/// missing `tenant_id` filter answers with the object instead of 404.
/// Runs, artifacts, tasks and logs keep random ids here; their own
/// suites already check them across two tenants.
struct Foreign {
    connection: Uuid,
    repository: Uuid,
    workflow: Uuid,
    work_item: Uuid,
    intake_rule: Uuid,
    schedule: Uuid,
    mcp_server: Uuid,
    skill: Uuid,
    llm_provider: Uuid,
    trace_destination: Uuid,
}

async fn seed_foreign(w: &common::driver::World) -> Foreign {
    let store = common::pg_store(w.pool.clone());
    let auth = AuthContext {
        user_id: w.member_user,
        tenant_id: w.member_tenant,
        tenant_slug: "org".to_owned(),
        role: TenantRole::Admin,
        login: "admin".to_owned(),
    };
    let now = common::fixed_now();
    let workflow = seed_workflow(&store, &auth, now).await;
    let (connection, repository) = seed_repository(&store, &auth, now).await;
    let work_item = seed_work_item(w, &store, repository, workflow, now).await;
    let intake_rule = seed_intake_rule(&store, &auth, repository, workflow, now).await;
    let schedule = seed_schedule(&store, &auth, repository, workflow, now).await;
    let mcp_server = seed_mcp_server(&store, &auth, now).await;
    let skill = seed_skill(&store, &auth, now).await;
    let llm_provider = seed_llm_provider(&store, &auth, now).await;
    Foreign {
        connection,
        repository,
        workflow,
        work_item,
        intake_rule,
        schedule,
        mcp_server,
        skill,
        llm_provider,
        trace_destination: seed_trace_destination(&store, &auth, now).await,
    }
}

async fn seed_trace_destination(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    TraceDestinationStore::create_trace_destination(
        store,
        auth,
        NewTraceDestination {
            id: TraceDestinationId::new(),
            name: "foreign".to_owned(),
            endpoint: OtlpEndpoint::parse("https://collector.example.com:4318").unwrap(),
            issuer: "https://factory.example.com".to_owned(),
            capture_content: false,
            enabled: true,
        },
        now,
    )
    .await
    .unwrap()
    .id
    .as_uuid()
}

async fn seed_workflow(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    let (_, sha) = factory_core::dsl_exec::parse_workflow(common::driver::WORKFLOW).unwrap();
    WorkflowStore::create_workflow_idempotent(
        store,
        auth,
        &IdempotencyKey::parse("foreign-wf").unwrap(),
        &CreateWorkflowRequest {
            name: "foreign".to_owned(),
            description: String::new(),
            workflow_yaml: common::driver::WORKFLOW.to_owned(),
            workflow_sha256: sha,
            layout: None,
        },
        now,
    )
    .await
    .unwrap()
    .into_inner()
    .workflow
    .id
    .as_uuid()
}

async fn seed_repository(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    now: chrono::DateTime<chrono::Utc>,
) -> (Uuid, Uuid) {
    let connection = RepositoryStore::insert_connection(
        store,
        auth,
        "github.com",
        &VerifiedInstallation {
            installation_id: 991,
            account_id: 991,
            account_login: "foreignorg".to_owned(),
            account_type: ForgeAccountType::Organization,
        },
        now,
    )
    .await
    .unwrap();
    let repository = store
        .create_repository(
            auth,
            &NewRepository {
                connection_id: connection.id,
                forge_repository_id: 99_100,
                owner: connection.account_login.clone(),
                name: "app".to_owned(),
                clone_url: "https://github.com/foreignorg/app.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Admins,
                    ..RepositorySettings::default()
                },
            },
            now,
        )
        .await
        .unwrap()
        .id
        .as_uuid();
    (connection.id.as_uuid(), repository)
}

async fn seed_work_item(
    w: &common::driver::World,
    store: &factory_store_pg::PgStore,
    repository: Uuid,
    workflow: Uuid,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    match store
        .enqueue_work_item(
            &NewWorkItem {
                tenant_id: w.member_tenant,
                repository_id: RepositoryId::from_uuid(repository),
                rule_id: None,
                schedule_id: None,
                source_id: None,
                source_kind: WorkSourceKind::Manual,
                external_dedup_key: None,
                external_id: None,
                external_url: None,
                external_issue_number: None,
                trigger_comment_id: None,
                title: "Foreign item".to_owned(),
                body: String::new(),
                prompt: "Do it".to_owned(),
                target_ref: "main".to_owned(),
                workflow_id: WorkflowId::from_uuid(workflow),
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
            now,
        )
        .await
        .unwrap()
    {
        EnqueueOutcome::Enqueued(item) => item.id.as_uuid(),
        EnqueueOutcome::Deduplicated(id) => id.as_uuid(),
        EnqueueOutcome::BacklogFull => panic!("unexpected backlog full"),
    }
}

async fn seed_intake_rule(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    repository: Uuid,
    workflow: Uuid,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    store
        .create_intake_rule(
            auth,
            &NewIntakeRule {
                repository_id: RepositoryId::from_uuid(repository),
                name: "foreign-rule".to_owned(),
                enabled: true,
                filter: TriggerFilter::GithubIssueLabeled {
                    label: "factory".to_owned(),
                },
                workflow_id: WorkflowId::from_uuid(workflow),
                target_ref: "main".to_owned(),
                priority: WorkPriority::High,
                prompt_template: String::new(),
                verify_command: Vec::new(),
                limits: LimitCeiling::default(),
                triage_config_json: json!({ "mode": "none" }),
            },
            now,
        )
        .await
        .unwrap()
        .id
        .as_uuid()
}

async fn seed_schedule(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    repository: Uuid,
    workflow: Uuid,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    store
        .create_schedule(
            auth,
            &ScheduleSpec {
                repository_id: RepositoryId::from_uuid(repository),
                name: "foreign-schedule".to_owned(),
                enabled: true,
                cron_expr: "0 3 * * *".to_owned(),
                target_ref: "main".to_owned(),
                prompt: "sweep".to_owned(),
                workflow_id: WorkflowId::from_uuid(workflow),
                verify_command: Vec::new(),
                limits: LimitCeiling::default(),
                priority: WorkPriority::Normal,
                overlap_policy: OverlapPolicy::Skip,
                misfire_policy: MisfirePolicy::FireOnce,
            },
            now,
        )
        .await
        .unwrap()
        .id
        .as_uuid()
}

async fn seed_mcp_server(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    let id = Uuid::new_v4();
    store
        .create_mcp_server(
            auth,
            &NewMcpServer {
                id: McpServerId::from_uuid(id),
                name: McpServerName::parse("foreign").unwrap(),
                transport: McpTransport::Http,
                endpoint_url: McpEndpointUrl::parse("https://mcp.example.com/mcp").unwrap(),
                auth_mode: McpAuthMode::None,
                oauth_scopes: None,
                oauth_client_profile: None,
            },
            now,
        )
        .await
        .unwrap();
    id
}

async fn seed_skill(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    store
        .create_skill(
            auth,
            &CreateSkillRequest {
                markdown: "---\nname: foreign\ndescription: Foreign.\n---\nBody.\n".to_owned(),
            },
            now,
        )
        .await
        .unwrap()
        .id
        .as_uuid()
}

async fn seed_llm_provider(
    store: &factory_store_pg::PgStore,
    auth: &AuthContext,
    now: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    let id = Uuid::new_v4();
    LlmProviderStore::insert_connection(
        store,
        auth,
        &NewLlmProviderConnection {
            id,
            kind: LlmProviderKind::openrouter(),
            display_name: "OpenRouter".to_owned(),
            key_label: None,
            account_label: None,
            config_json: json!({}),
            secret_encrypted: Some(vec![1]),
            key_id: Some("v1".to_owned()),
            provider_expires_at: None,
        },
        now,
    )
    .await
    .unwrap();
    id
}

/// The seeded foreign id a path-addressable operation should name, if its
/// path names one of the seeded kinds. Workflows come before the nested
/// MCP/LLM bindings, whose parent lookup is the tenant check under test.
fn foreign_id(op: &common::conformance::Operation<'_>, foreign: &Foreign) -> Option<Uuid> {
    let path = op.path;
    if path.contains("/work-items/") {
        Some(foreign.work_item)
    } else if path.contains("/intake-rules/") {
        Some(foreign.intake_rule)
    } else if path.contains("/schedules/") {
        Some(foreign.schedule)
    } else if path.contains("/workflows/") {
        Some(foreign.workflow)
    } else if path.contains("/mcp-servers/") {
        Some(foreign.mcp_server)
    } else if path.contains("/repositories/") {
        Some(foreign.repository)
    } else if path.contains("/trace-destinations/") {
        Some(foreign.trace_destination)
    } else if path.contains("/skills/") {
        Some(foreign.skill)
    } else if path.contains("/llm-providers/") && path.contains("{id}") {
        Some(foreign.llm_provider)
    } else if path.contains("/forge/connections/") {
        Some(foreign.connection)
    } else {
        None
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn every_documented_refusal(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let foreign = seed_foreign(&w).await;
    let disabled = {
        let mut state = w.state.clone();
        state.config.local_login_enabled = false;
        common::build_router(state)
    };
    let mut mismatches = Vec::new();
    let spec = Spec::checked_in();
    // Methods each path serves, to pick one it does not for the 405 case.
    let mut path_methods: std::collections::HashMap<&str, Vec<Method>> =
        std::collections::HashMap::new();
    for op in spec.operations() {
        path_methods
            .entry(op.path)
            .or_default()
            .push(op.method.clone());
    }
    for op in spec.operations() {
        let admin = call(
            &op,
            &w.admin,
            w.admin_tenant,
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let public = op.value["security"].as_array().is_none_or(|s| {
            s.iter()
                .all(|r| r.as_object().is_some_and(serde_json::Map::is_empty))
        });
        for status in [400_u16, 401, 403, 404, 405, 413, 415, 422] {
            // 405 is undocumented by design (axum answers it for every path),
            // so it runs for every operation; the rest only when documented.
            if status != 405
                && (!documents(&op, status) || NEEDS_A_RESOURCE.contains(&(op.id, status)))
            {
                continue;
            }
            let mut request = admin.clone();
            let mut router = &w.router;
            match status {
                400 if op.path.contains('{') => {
                    // Not UTF-8 once decoded, so it parses as nothing.
                    let start = op.path.find('{').unwrap();
                    let index = op.path[..start].matches('/').count();
                    let (path, query) = request.uri.split_once('?').unwrap_or((&request.uri, ""));
                    let mut segments: Vec<&str> = path.split('/').collect();
                    segments[index] = "%FF";
                    request.uri = format!("{}?{query}", segments.join("/"));
                }
                400 if op.id == "github_webhook" => {
                    let bad = "{".to_owned();
                    request.headers = vec![
                        ("x-github-delivery", Uuid::new_v4().to_string()),
                        ("x-github-event", "issues".to_owned()),
                        (
                            "x-hub-signature-256",
                            common::driver::sign_github_webhook(bad.as_bytes()),
                        ),
                    ];
                    request.body = Some(bad);
                }
                400 if request.body.is_some() => request.body = Some("{".to_owned()),
                400 => request.uri.push_str("?bogus=1"),
                // Public routes answer 401 to bad credentials / bad HMAC.
                401 if op.id == "github_webhook" => {
                    request.headers = vec![
                        ("x-github-delivery", Uuid::new_v4().to_string()),
                        ("x-github-event", "issues".to_owned()),
                        ("x-hub-signature-256", "sha256=00".to_owned()),
                    ];
                }
                401 if public => {
                    request.body = Some(
                        json!({ "username": "admin", "password": "wrong password!" }).to_string(),
                    );
                }
                401 => request.token = None,
                403 if public => request
                    .headers
                    .push(("origin", "https://evil.example".to_owned())),
                403 => {
                    request = call(
                        &op,
                        &w.member,
                        w.member_tenant,
                        w.admin_user,
                        Uuid::new_v4(),
                    );
                }
                404 if matches!(
                    op.id,
                    "local_token" | "list_local_users" | "create_local_user" | "change_password"
                ) =>
                {
                    router = &disabled;
                }
                // Another tenant's id, an unknown kind, or a filter naming nothing.
                404 if op.path.contains("{tenant_id}") => {
                    request = call(
                        &op,
                        &w.admin,
                        w.member_tenant,
                        w.member_user,
                        Uuid::new_v4(),
                    );
                }
                404 if let Some(foreign_id) = foreign_id(&op, &foreign) => {
                    request = call(&op, &w.admin, w.admin_tenant, w.admin_user, foreign_id);
                }
                404 if op.path.contains("{kind}") => {
                    request.uri = request
                        .uri
                        .replace("/openrouter/", "/nope/")
                        .replace("/bedrock/", "/nope/");
                }
                404 if op.id == "list_runs" => {
                    request.uri = format!("{}?workflow_id={}", request.uri, Uuid::new_v4());
                }
                404 if op.id == "create_run" => {
                    let mut body = valid_body(op.id);
                    body.as_object_mut().unwrap().remove("repo_url");
                    body["repository_id"] = json!(Uuid::new_v4());
                    request.body = Some(body.to_string());
                }
                404 => {}
                413 if op.path.starts_with("/webhooks/") => {
                    request.body =
                        Some("a".repeat(factory_api::webhook_verify::MAX_WEBHOOK_BODY_BYTES + 1));
                }
                413 => request.body = Some("a".repeat(256 * 1024 + 1)),
                405 => {
                    // A method the path does not serve: the router must answer
                    // 405 (the conforming router skips undocumented 405s).
                    let served = path_methods.get(op.path).cloned().unwrap_or_default();
                    for candidate in [
                        Method::GET,
                        Method::POST,
                        Method::PUT,
                        Method::PATCH,
                        Method::DELETE,
                    ] {
                        if !served.contains(&candidate) {
                            request.method = candidate;
                            break;
                        }
                    }
                }
                // An ill-formed Idempotency-Key is a 422 from the header
                // extractor, on every operation that takes one.
                422 if op.value["parameters"].as_array().is_some_and(|params| {
                    params.iter().any(|p| p["name"] == "Idempotency-Key")
                }) =>
                {
                    request.headers.push(("idempotency-key", "a b".to_owned()));
                }
                // Schema-invalid JSON data (valid syntax, wrong shape) is a
                // 422 from ApiJson; query-only 422s are covered elsewhere.
                // A JSON string, not an array: serde reads [] as an
                // all-default struct.
                422 if request.body.is_some() => {
                    request.body = Some("\"not an object\"".to_owned());
                }
                422 => continue,
                _ => request
                    .headers
                    .push(("content-type", "text/plain".to_owned())),
            }
            let (got, body) = request.send(router).await;
            if got != status {
                mismatches.push(format!("{} wanted {status}, got {got}: {body}", op.id));
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Breaks storage while sessions still resolve: every table that resolution
/// does not read is gone, the others refuse writes, and local accounts and
/// tenants keep only the columns resolution reads.
async fn break_storage(pool: &PgPool) {
    sqlx::raw_sql(
        "DO $$
         DECLARE
           t text;
           c text;
           kept text[] := ARRAY['sessions', 'users', 'identities', 'tenants',
                               'tenant_memberships', 'local_credentials'];
         BEGIN
           FOR t IN SELECT tablename FROM pg_tables
                    WHERE schemaname = 'public' AND tablename <> ALL(kept)
           LOOP EXECUTE format('ALTER TABLE %I RENAME TO %I', t, t || '_gone'); END LOOP;
           CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
             AS 'BEGIN RAISE EXCEPTION ''injected storage failure''; END';
           FOREACH t IN ARRAY kept LOOP
             EXECUTE format('CREATE TRIGGER refuse BEFORE INSERT OR UPDATE OR DELETE ON %I
                             FOR EACH STATEMENT EXECUTE FUNCTION refuse()', t);
           END LOOP;
           FOR t, c IN SELECT table_name, column_name FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND ((table_name = 'local_credentials'
                            AND column_name NOT IN ('user_id', 'disabled_at'))
                        OR (table_name = 'identities'
                            AND column_name NOT IN ('user_id', 'provider', 'external_login'))
                        OR (table_name = 'tenants'
                            AND column_name NOT IN ('id', 'slug')))
           LOOP EXECUTE format('ALTER TABLE %I RENAME %I TO %I', t, c, c || '_gone');
           END LOOP;
         END $$;",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn every_documented_storage_failure(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    // A second member, so member changes get as far as writing.
    let mut add = Call::new(
        Method::POST,
        format!("/v1/tenants/{}/memberships", w.admin_tenant),
        &w.admin,
    );
    add.body =
        Some(json!({ "provider": "github", "subject": "333", "role": "member" }).to_string());
    let (status, body) = add.send(&w.router).await;
    assert_eq!(status, 201, "{body}");
    break_storage(&w.pool).await;
    let mut mismatches = Vec::new();
    for op in Spec::checked_in().operations() {
        // The rest are still sent: the router rejects an undocumented 500.
        let mut request = call(&op, &w.admin, w.admin_tenant, w.member_user, Uuid::new_v4());
        if op.id == "switch_tenant" {
            request.body = Some(json!({ "slug": w.admin_tenant.to_string() }).to_string());
        }
        let (got, body) = request.send(&w.router).await;
        if documents(&op, 500) && got != 500 {
            mismatches.push(format!("{} wanted 500, got {got}: {body}", op.id));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Makes every query on `table` hang until the guard is dropped.
async fn lock(pool: &PgPool, table: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// Fills a pool of `slots` with requests stuck on a locked table, asserts
/// `probe` is shed with `503`, then that the stuck ones end in `504`.
async fn overload(router: &Router, stuck: &Call, slots: usize, probe: &Call) {
    let held: Vec<_> = (0..slots)
        .map(|_| {
            let (router, call) = (router.clone(), stuck.clone());
            tokio::spawn(async move { call.send(&router).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, body) = probe.send(router).await;
    assert_eq!(status, 503, "{}: {body}", probe.uri);
    for request in held {
        let (status, body) = request.await.unwrap();
        assert_eq!(status, 504, "{}: {body}", stuck.uri);
    }
}

fn anonymous(uri: &str, body: &Value) -> Call {
    let mut call = Call::new(Method::POST, uri, "");
    call.token = None;
    call.body = Some(body.to_string());
    call
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn overload_and_timeouts(pool: PgPool) {
    let w = world(pool, |state| {
        state.config.max_concurrency = 1;
        state.config.request_timeout = Duration::from_secs(1);
    })
    .await;
    let code = anonymous("/auth/device/code", &json!(null));
    let code = Call { body: None, ..code };
    let poll = anonymous("/auth/device/token", &valid_body("device_token"));
    let login = anonymous("/auth/local/token", &valid_body("local_token"));

    let guard = lock(&w.pool, "oauth_device_codes").await;
    tokio::join!(
        // Issuance has its own pool of four and a fixed five-second budget.
        overload(&w.router, &code, 4, &code),
        overload(&w.router, &poll, 1, &poll),
    );
    guard.rollback().await.unwrap();
    // Those five spent the per-address budget of five a minute.
    assert_eq!(code.send(&w.router).await.0, 429);

    let guard = lock(&w.pool, "skills").await;
    let skills = Call::new(Method::GET, "/v1/skills", &w.admin);
    // Cross-route probe: with one slot, `/v1/mcp-servers` must be shed while
    // `/v1/skills` holds it — the pool is shared across routes, not per route.
    let probe = Call::new(Method::GET, "/v1/mcp-servers", &w.admin);
    overload(&w.router, &skills, 1, &probe).await;
    guard.rollback().await.unwrap();

    let guard = lock(&w.pool, "local_credentials").await;
    overload(&w.router, &login, 4, &login).await;
    guard.rollback().await.unwrap();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn password_attempts_are_limited(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let mut state = w.state.clone();
    state.config.login_limiter = LoginRateLimiter::new(1, Vec::new());
    let router = common::build_router(state);

    let login = anonymous("/auth/local/token", &valid_body("local_token"));
    assert_eq!(login.send(&router).await.0, 200);
    assert_eq!(login.send(&router).await.0, 429);
    let mut change = Call::new(Method::PUT, "/v1/me/password", &w.admin);
    change.body = Some(valid_body("change_password").to_string());
    assert_eq!(change.send(&router).await.0, 429);
}

/// Top-level PATCH properties explicitly documented as clearable with `null`.
/// Any other PATCH property must be non-nullable in the spec and refuse
/// `{field: null}` with `422`.
const CLEARABLE_PATCH_FIELDS: [(&str, &str); 4] = [
    ("patch_llm_provider", "local_expires_at"),
    ("patch_llm_provider", "spend_ceiling_micros_usd"),
    ("patch_mcp_server", "oauth_client_profile"),
    ("patch_mcp_server", "oauth_scopes"),
];

fn schema_allows_null(schema: &Value) -> bool {
    let type_null = match &schema["type"] {
        Value::String(t) => t == "null",
        Value::Array(types) => types.iter().any(|t| t.as_str() == Some("null")),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => false,
    };
    let comb_null = ["oneOf", "anyOf"].into_iter().any(|key| {
        schema[key]
            .as_array()
            .is_some_and(|variants| variants.iter().any(schema_allows_null))
    });
    type_null || comb_null
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn patch_rejects_explicit_null_on_non_clearable_fields(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let spec = Spec::checked_in();
    let mut checked = 0usize;
    let mut mismatches = Vec::new();

    for op in spec
        .operations()
        .into_iter()
        .filter(|op| op.method == Method::PATCH)
    {
        let raw_schema = &op.value["requestBody"]["content"]["application/json"]["schema"];
        let schema = spec.resolve(raw_schema);
        let props = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("PATCH {} has no object properties", op.id));
        for (field, prop_schema) in props {
            let clearable = CLEARABLE_PATCH_FIELDS.contains(&(op.id, field.as_str()));
            if clearable {
                if !schema_allows_null(prop_schema) {
                    mismatches.push(format!(
                        "{}.{field} is listed as clearable but its schema is not nullable",
                        op.id
                    ));
                }
                continue;
            }
            if schema_allows_null(prop_schema) {
                mismatches.push(format!(
                    "{}.{field} schema allows null despite not being clearable",
                    op.id
                ));
            }
            let mut req = call(&op, &w.admin, w.admin_tenant, w.admin_user, Uuid::new_v4());
            req.body = Some(json!({ field: Value::Null }).to_string());
            let (status, body) = req.send(&w.router).await;
            if status != 422 {
                mismatches.push(format!(
                    "{} {{{field}: null}} wanted 422, got {status}: {body}",
                    op.id
                ));
            }
            checked += 1;
        }
    }

    assert!(
        checked > 0,
        "expected at least one non-clearable PATCH field"
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
