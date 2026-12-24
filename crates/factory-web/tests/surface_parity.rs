//! One authz, tenancy, `SoD` and validation matrix run against both `/v1` and
//! `/ui`: each row is the same operation on both surfaces and must be refused
//! with the same status and problem type.

#![allow(clippy::unwrap_used, clippy::expect_used)]
// Test code: a bad index is a failed test, and a matrix is one long list.
#![allow(clippy::indexing_slicing, clippy::too_many_lines)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::identity::{
    AuthContext, ExternalIdentity, GroupSync, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::ids::{ApprovalId, CommitSha, IdempotencyKey, RelativeArtifactPath, RunId};
use factory_core::llm_provider::{LlmProviderKind, LlmProviderStore, NewLlmProviderConnection};
use factory_core::model::{CreateRunRequest, RunLimits, RunTarget, RunWorkflowSource};
use factory_core::ports::{
    ArtifactStore, Clock, PutArtifactRequest, RunControlStore, RunQueryStore,
};
use factory_store_pg::PgStore;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap()
    }
}

struct ReadyNow;
#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// One user with a CLI session for `/v1` and a browser session for `/ui`.
struct User {
    auth: AuthContext,
    cli: String,
    browser: String,
}

async fn user(store: &PgStore, subject: &str, org_role: Option<TenantRole>) -> User {
    let now = FixedClock.now();
    let groups: Vec<GroupSync> = org_role
        .map(|role| GroupSync {
            external_group_id: "9000".to_owned(),
            name: "acme".to_owned(),
            role,
        })
        .into_iter()
        .collect();
    let login = format!("user{subject}");
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.clone(),
                email: None,
            },
            &groups,
            now,
        )
        .await
        .unwrap();
    // The org tenant for its members, else the personal tenant.
    let (tenant_id, role) = match org_role {
        Some(role) => {
            let org = outcome
                .memberships
                .iter()
                .find(|m| m.tenant_id != outcome.personal_tenant_id)
                .unwrap();
            (org.tenant_id, role)
        }
        None => (outcome.personal_tenant_id, TenantRole::Owner),
    };
    let cli = format!("cli-session-token-{subject}");
    let browser = format!("browser-session-token-{subject}");
    for (raw, kind) in [(&cli, SessionKind::Cli), (&browser, SessionKind::Browser)] {
        store
            .create_session(&NewSession {
                token_sha256: hash_session_token(raw),
                user_id: outcome.user_id,
                tenant_id,
                kind,
                expires_at: now + chrono::Duration::days(1),
                created_at: now,
            })
            .await
            .unwrap();
    }
    User {
        auth: AuthContext {
            user_id: outcome.user_id,
            tenant_id,
            tenant_slug: login.clone(),
            role,
            login,
        },
        cli,
        browser,
    }
}

fn app(store: &Arc<PgStore>) -> Router {
    let state = ApiState {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        identity_provider: Arc::new(
            GithubProvider::new(
                "test-client-id".to_owned(),
                SecretString::from("test-client-secret"),
            )
            .unwrap(),
        ),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: store.clone(),
        repository_store: store.clone(),
        work_item_store: store.clone(),
        intake_rule_store: store.clone(),
        schedule_store: store.clone(),
        webhook_store: store.clone(),
        status_outbox_store: store.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store.clone(),
        mcp_oauth: None,
        llm_enrollments: Arc::new(factory_core::llm_provider::LlmEnrollmentRegistry::new()),
        secret_sealer: None,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::new(AtomicBool::new(false)),
    };
    factory_web::mount_web_and_metrics(build_router(state.clone()), state)
}

/// `/v1` request with a Bearer session and a fresh `Idempotency-Key`.
fn v1(user: &User, method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {}", user.cli))
        .header("idempotency-key", Uuid::new_v4().to_string());
    match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => builder.body(Body::empty()),
    }
    .unwrap()
}

fn csrf(user: &User) -> String {
    factory_web::auth::csrf_token_for(hash_session_token(&user.browser).as_str())
}

fn ui(user: &User, method: Method, uri: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("factory_session={}", user.browser))
}

fn ui_get(user: &User, uri: &str) -> Request<Body> {
    ui(user, Method::GET, uri).body(Body::empty()).unwrap()
}

/// An HTML form post; `fields` are already percent-encoded.
fn ui_form(user: &User, uri: &str, fields: &str) -> Request<Body> {
    ui(user, Method::POST, uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("csrf_token={}&{fields}", csrf(user))))
        .unwrap()
}

/// A `fetch()` JSON post, as the workflow editor sends it.
fn ui_json(user: &User, uri: &str, body: &Value) -> Request<Body> {
    ui(user, Method::POST, uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", csrf(user))
        .header("idempotency-key", Uuid::new_v4().to_string())
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 4 * 1024 * 1024).await.unwrap().to_vec();
    (parts.status, parts.headers, body)
}

/// Asserts a problem document with `status` and returns its `type`.
async fn problem(router: &Router, request: Request<Body>, status: StatusCode) -> String {
    let what = format!("{} {}", request.method(), request.uri());
    let (got, headers, body) = send(router, request).await;
    let text = String::from_utf8_lossy(&body);
    assert_eq!(got, status, "{what}: {text}");
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "application/problem+json",
        "{what}"
    );
    let problem: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["status"], status.as_u16(), "{what}");
    problem["type"].as_str().unwrap().to_owned()
}

/// One matrix row.
async fn both(router: &Router, status: StatusCode, api: Request<Body>, web: Request<Body>) {
    let pair = format!("{} vs {}", api.uri(), web.uri());
    let api = problem(router, api, status).await;
    let web = problem(router, web, status).await;
    assert_eq!(api, web, "{pair}");
}

async fn created(router: &Router, request: Request<Body>) -> Value {
    let (status, _, body) = send(router, request).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    serde_json::from_slice(&body).unwrap()
}

/// A run parked at its approval gate, with `plan.md` attached.
struct Gate {
    run: RunId,
    approval: ApprovalId,
    artifact: Uuid,
}

async fn gate(store: &PgStore, creator: &AuthContext) -> Gate {
    let now = FixedClock.now();
    let run = store
        .create_run_idempotent(
            creator,
            &IdempotencyKey::parse(&Uuid::new_v4().to_string()).unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "walking-skeleton".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: RunTarget::Url("https://github.com/org/repo.git".to_owned()),
                base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567")
                    .unwrap(),
                prompt: "work".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();
    let task = store.list_tasks(creator, run.id).await.unwrap()[0].id;
    let plan = store
        .put_artifact(
            creator,
            PutArtifactRequest {
                run_id: run.id,
                task_id: task,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workflow_tasks SET state_name = 'WaitForApproval', status = 'waiting_approval' \
         WHERE id = $1",
    )
    .bind(task.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();
    let approval = ApprovalId::new();
    sqlx::query(
        "INSERT INTO approval_requests (id, run_id, task_id, plan_artifact_id, plan_sha256, \
             base_commit_sha, workflow_sha256, prompt, status, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'Approve?', 'pending', $8, $9)",
    )
    .bind(approval.as_uuid())
    .bind(run.id.as_uuid())
    .bind(task.as_uuid())
    .bind(plan.id.as_uuid())
    .bind(plan.sha256.as_str())
    .bind(run.base_commit_sha.as_str())
    .bind(run.workflow_sha256.as_str())
    .bind(now)
    .bind(now + chrono::Duration::hours(1))
    .execute(store.pool())
    .await
    .unwrap();
    Gate {
        run: run.id,
        approval,
        artifact: plan.id.as_uuid(),
    }
}

const YAML: &str =
    "version: \"1\"\nname: parity\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
const SKILL: &str = "---\nname: review\ndescription: Reviews.\n---\nBody\n";

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The resources every row is aimed at, owned by the org tenant.
struct Fixture {
    workflow: String,
    skill: String,
    mcp: String,
    llm: Uuid,
}

async fn fixture(router: &Router, store: &PgStore, admin: &User) -> Fixture {
    let workflow = created(
        router,
        v1(
            admin,
            Method::POST,
            "/v1/workflows",
            Some(json!({"workflow_yaml": YAML})),
        ),
    )
    .await;
    let skill = created(
        router,
        v1(
            admin,
            Method::POST,
            "/v1/skills",
            Some(json!({"markdown": SKILL})),
        ),
    )
    .await;
    let mcp = created(
        router,
        v1(
            admin,
            Method::POST,
            "/v1/mcp-servers",
            Some(json!({"name": "tools", "transport": "http",
                        "endpoint_url": "https://example.com/mcp", "auth_mode": "none"})),
        ),
    )
    .await;
    let llm = store
        .insert_connection(
            &admin.auth,
            &NewLlmProviderConnection {
                id: Uuid::new_v4(),
                kind: LlmProviderKind::openrouter(),
                display_name: "router".to_owned(),
                key_label: Some("factory-acme".to_owned()),
                account_label: None,
                config_json: json!({}),
                secret_encrypted: Some(vec![1]),
                key_id: Some("v1".to_owned()),
                provider_expires_at: None,
            },
            FixedClock.now(),
        )
        .await
        .unwrap();
    Fixture {
        workflow: workflow["workflow"]["id"].as_str().unwrap().to_owned(),
        skill: skill["id"].as_str().unwrap().to_owned(),
        mcp: mcp["id"].as_str().unwrap().to_owned(),
        llm: llm.id,
    }
}

/// Every admin write, as `user`, expecting both surfaces to refuse alike.
async fn writes_are_refused(router: &Router, user: &User, f: &Fixture, status: StatusCode) {
    let Fixture {
        workflow,
        skill,
        mcp,
        llm,
    } = f;
    let revision = json!({"workflow_yaml": YAML});
    both(
        router,
        status,
        v1(
            user,
            Method::POST,
            &format!("/v1/workflows/{workflow}/revisions"),
            Some(revision.clone()),
        ),
        ui_json(
            user,
            &format!("/ui/workflows/{workflow}/revisions"),
            &revision,
        ),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::DELETE,
            &format!("/v1/workflows/{workflow}"),
            None,
        ),
        ui_form(user, &format!("/ui/workflows/{workflow}/delete"), ""),
    )
    .await;
    both(
        router,
        status,
        v1(user, Method::DELETE, &format!("/v1/skills/{skill}"), None),
        ui_form(user, &format!("/ui/skills/{skill}/delete"), ""),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::PATCH,
            &format!("/v1/mcp-servers/{mcp}"),
            Some(json!({"enabled": false})),
        ),
        ui_form(
            user,
            &format!("/ui/mcp-servers/{mcp}/enabled"),
            "enabled=false",
        ),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::POST,
            &format!("/v1/mcp-servers/{mcp}/clear-oauth"),
            None,
        ),
        ui_form(user, &format!("/ui/mcp-servers/{mcp}/clear-oauth"), ""),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::DELETE,
            &format!("/v1/mcp-servers/{mcp}"),
            None,
        ),
        ui_form(user, &format!("/ui/mcp-servers/{mcp}/delete"), ""),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::POST,
            &format!("/v1/workflows/{workflow}/mcp-servers/{mcp}"),
            Some(json!({})),
        ),
        ui_form(
            user,
            &format!("/ui/workflows/{workflow}/mcp-servers/{mcp}/bind"),
            "",
        ),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::PATCH,
            &format!("/v1/llm-providers/{llm}"),
            Some(json!({"enabled": false})),
        ),
        ui_form(
            user,
            &format!("/ui/llm-providers/{llm}/enabled"),
            "enabled=false",
        ),
    )
    .await;
    both(
        router,
        status,
        v1(
            user,
            Method::DELETE,
            &format!("/v1/llm-providers/{llm}"),
            None,
        ),
        ui_form(user, &format!("/ui/llm-providers/{llm}/disconnect"), ""),
    )
    .await;
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn authz_and_tenancy_match(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let admin = user(&store, "1", Some(TenantRole::Admin)).await;
    let member = user(&store, "2", Some(TenantRole::Member)).await;
    let outsider = user(&store, "3", None).await;
    let router = app(&store);
    let f = fixture(&router, &store, &admin).await;
    let gate = gate(&store, &admin.auth).await;
    let (run, approval, artifact) = (gate.run, gate.approval, gate.artifact);

    // Another tenant: everything is `404`.
    writes_are_refused(&router, &outsider, &f, StatusCode::NOT_FOUND).await;
    let not_found = StatusCode::NOT_FOUND;
    for (api, web) in [
        (format!("/v1/runs/{run}"), format!("/ui/runs/{run}")),
        (
            format!("/v1/runs/{run}/artifacts/{artifact}"),
            format!("/ui/runs/{run}/artifacts/{artifact}?download=1"),
        ),
        (
            format!("/v1/workflows/{}", f.workflow),
            format!("/ui/workflows/{}", f.workflow),
        ),
    ] {
        both(
            &router,
            not_found,
            v1(&outsider, Method::GET, &api, None),
            ui_get(&outsider, &web),
        )
        .await;
    }
    let decide = |who: &User| {
        (
            v1(
                who,
                Method::POST,
                &format!("/v1/runs/{run}/approvals/decision"),
                Some(json!({"decision": "approve", "approval_id": approval})),
            ),
            ui_form(
                who,
                &format!("/ui/runs/{run}/decision"),
                &format!("decision=approve&approval_id={approval}"),
            ),
        )
    };
    let (api, web) = decide(&outsider);
    both(&router, not_found, api, web).await;

    // Separation of duties: the creator cannot decide.
    let (api, web) = decide(&admin);
    both(&router, StatusCode::FORBIDDEN, api, web).await;

    // A member of the tenant is not an admin, however bad the input is.
    let forbidden = StatusCode::FORBIDDEN;
    writes_are_refused(&router, &member, &f, forbidden).await;
    for markdown in [SKILL, "not a skill", "bad\0skill"] {
        both(
            &router,
            forbidden,
            v1(
                &member,
                Method::POST,
                "/v1/skills",
                Some(json!({"markdown": markdown})),
            ),
            ui_form(
                &member,
                "/ui/skills",
                &format!("markdown={}", encode(markdown)),
            ),
        )
        .await;
    }
    for yaml in [YAML, "states: ["] {
        let body = json!({"workflow_yaml": yaml});
        both(
            &router,
            forbidden,
            v1(&member, Method::POST, "/v1/workflows", Some(body.clone())),
            ui_json(&member, "/ui/workflows", &body),
        )
        .await;
    }
    both(
        &router,
        forbidden,
        v1(
            &member,
            Method::POST,
            "/v1/mcp-servers",
            Some(json!({"name": "no spaces", "transport": "http",
                        "endpoint_url": "nope", "auth_mode": "none"})),
        ),
        ui_form(
            &member,
            "/ui/mcp-servers",
            "name=no+spaces&transport=http&endpoint_url=nope&auth_mode=none",
        ),
    )
    .await;

    // A revoked session is `401` everywhere.
    for raw in [&member.cli, &member.browser] {
        store
            .revoke_session(&hash_session_token(raw), FixedClock.now())
            .await
            .unwrap();
    }
    writes_are_refused(&router, &member, &f, StatusCode::UNAUTHORIZED).await;
    let (api, web) = decide(&member);
    both(&router, StatusCode::UNAUTHORIZED, api, web).await;
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn validation_and_errors_match(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let admin = user(&store, "1", Some(TenantRole::Admin)).await;
    let member = user(&store, "2", Some(TenantRole::Member)).await;
    let router = app(&store);
    let f = fixture(&router, &store, &admin).await;
    let gate = gate(&store, &admin.auth).await;
    let (run, approval) = (gate.run, gate.approval);
    let invalid = StatusCode::UNPROCESSABLE_ENTITY;

    let long = "a".repeat(4097);
    for (decision, field, text) in [
        ("approve", "comment", "bad\0"),
        ("approve", "comment", long.as_str()),
        ("reject", "feedback", "bad\0"),
        ("reject", "feedback", long.as_str()),
        ("reject", "feedback", "  \n "),
    ] {
        let mut body = json!({"decision": decision, "approval_id": approval});
        body[field] = json!(text);
        both(
            &router,
            invalid,
            v1(
                &member,
                Method::POST,
                &format!("/v1/runs/{run}/approvals/decision"),
                Some(body),
            ),
            ui_form(
                &member,
                &format!("/ui/runs/{run}/decision"),
                &format!(
                    "decision={decision}&approval_id={approval}&comment={}",
                    encode(text)
                ),
            ),
        )
        .await;
    }

    let oversize = format!("{SKILL}{}", "a".repeat(128 * 1024));
    for markdown in ["not a skill", "bad\0skill", oversize.as_str()] {
        both(
            &router,
            invalid,
            v1(
                &admin,
                Method::POST,
                "/v1/skills",
                Some(json!({"markdown": markdown})),
            ),
            ui_form(
                &admin,
                "/ui/skills",
                &format!("markdown={}", encode(markdown)),
            ),
        )
        .await;
    }

    let big = "a".repeat(64 * 1024 + 1);
    for yaml in ["bad\0yaml", "states: [", big.as_str()] {
        let body = json!({"workflow_yaml": yaml});
        both(
            &router,
            invalid,
            v1(
                &admin,
                Method::POST,
                "/v1/workflows/validate",
                Some(body.clone()),
            ),
            ui_json(&admin, "/ui/workflows/validate", &json!({"yaml": yaml})),
        )
        .await;
        both(
            &router,
            invalid,
            v1(&admin, Method::POST, "/v1/workflows", Some(body.clone())),
            ui_json(&admin, "/ui/workflows", &body),
        )
        .await;
    }

    // Publishing conflicts and a missing `Idempotency-Key`.
    let stale = json!({"workflow_yaml": YAML, "expected_revision": 7});
    let workflow = &f.workflow;
    both(
        &router,
        StatusCode::CONFLICT,
        v1(
            &admin,
            Method::POST,
            &format!("/v1/workflows/{workflow}/revisions"),
            Some(stale.clone()),
        ),
        ui_json(
            &admin,
            &format!("/ui/workflows/{workflow}/revisions"),
            &stale,
        ),
    )
    .await;
    let fresh = json!({"workflow_yaml": YAML});
    for (api_uri, web_uri) in [
        ("/v1/workflows".to_owned(), "/ui/workflows".to_owned()),
        (
            format!("/v1/workflows/{workflow}/revisions"),
            format!("/ui/workflows/{workflow}/revisions"),
        ),
    ] {
        let mut api = v1(&admin, Method::POST, &api_uri, Some(fresh.clone()));
        api.headers_mut().remove("idempotency-key");
        let mut web = ui_json(&admin, &web_uri, &fresh);
        web.headers_mut().remove("idempotency-key");
        both(&router, StatusCode::BAD_REQUEST, api, web).await;
    }

    let scopes = "a".repeat(2049);
    for (name, oauth_scopes) in [(" padded ", ""), ("ok", "bad\0"), ("ok", scopes.as_str())] {
        both(
            &router,
            invalid,
            v1(
                &admin,
                Method::POST,
                "/v1/mcp-servers",
                Some(json!({"name": name, "transport": "http",
                            "endpoint_url": "https://example.com/mcp", "auth_mode": "none",
                            "oauth_scopes": oauth_scopes})),
            ),
            ui_form(
                &admin,
                "/ui/mcp-servers",
                &format!(
                    "name={}&transport=http&endpoint_url={}&auth_mode=none&oauth_scopes={}",
                    encode(name),
                    encode("https://example.com/mcp"),
                    encode(oauth_scopes)
                ),
            ),
        )
        .await;
    }
    // A ceiling that names no tool is refused, not widened to "all tools".
    let mcp = &f.mcp;
    both(
        &router,
        invalid,
        v1(
            &admin,
            Method::POST,
            &format!("/v1/workflows/{workflow}/mcp-servers/{mcp}"),
            Some(json!({"allowed_tools": []})),
        ),
        ui_form(
            &admin,
            &format!("/ui/workflows/{workflow}/mcp-servers/{mcp}/bind"),
            "allowed_tools=%2C",
        ),
    )
    .await;
}

/// Refusals only the browser surface can make are problem documents too.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn browser_only_refusals_are_problem_documents(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let admin = user(&store, "1", None).await;
    let router = app(&store);
    let parse = |token: Option<String>, body: String| {
        let mut request = ui(&admin, Method::POST, "/ui/skills/parse");
        if let Some(token) = token {
            request = request.header("x-csrf-token", token);
        }
        request.body(Body::from(body)).unwrap()
    };

    let (status, ..) = send(&router, parse(Some(csrf(&admin)), SKILL.to_owned())).await;
    assert_eq!(status, StatusCode::OK);
    let forbidden = StatusCode::FORBIDDEN;
    problem(&router, parse(None, SKILL.to_owned()), forbidden).await;
    let mut cross_origin = parse(Some(csrf(&admin)), SKILL.to_owned());
    cross_origin
        .headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    problem(&router, cross_origin, forbidden).await;
    problem(
        &router,
        parse(Some(csrf(&admin)), "bad\0".to_owned()),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    let huge = "a".repeat(256 * 1024 + 1);
    let mut too_large = parse(Some(csrf(&admin)), huge.clone());
    too_large
        .headers_mut()
        .insert(header::CONTENT_LENGTH, huge.len().into());
    problem(&router, too_large, StatusCode::PAYLOAD_TOO_LARGE).await;
}

/// Artifact downloads carry the same headers, decisions are counted once on
/// either surface, and both removal actions keep the revocation reminder.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn successful_operations_match(pool: PgPool) {
    let metrics = factory_web::install_prometheus_recorder().unwrap();
    let approved = || {
        metrics
            .render()
            .lines()
            .find_map(|line| {
                line.strip_prefix("factory_approvals_total{decision=\"approved\"} ")
                    .map(|n| n.parse::<u64>().unwrap())
            })
            .unwrap_or(0)
    };
    let store = Arc::new(PgStore::new(pool));
    let admin = user(&store, "1", Some(TenantRole::Admin)).await;
    let member = user(&store, "2", Some(TenantRole::Member)).await;
    let router = app(&store);
    let f = fixture(&router, &store, &admin).await;
    let first = gate(&store, &admin.auth).await;
    let second = gate(&store, &admin.auth).await;

    let (run, artifact) = (first.run, first.artifact);
    let api = send(
        &router,
        v1(
            &admin,
            Method::GET,
            &format!("/v1/runs/{run}/artifacts/{artifact}"),
            None,
        ),
    )
    .await;
    let web = send(
        &router,
        ui_get(
            &admin,
            &format!("/ui/runs/{run}/artifacts/{artifact}?download=1"),
        ),
    )
    .await;
    assert_eq!((api.0, &api.2), (web.0, &web.2));
    assert_eq!(api.0, StatusCode::OK);
    for name in [
        header::ETAG,
        header::CONTENT_TYPE,
        header::CONTENT_DISPOSITION,
        header::CONTENT_SECURITY_POLICY,
        header::CACHE_CONTROL,
        header::X_CONTENT_TYPE_OPTIONS,
    ] {
        assert!(api.1.contains_key(&name), "{name}");
        assert_eq!(api.1.get(&name), web.1.get(&name), "{name}");
    }

    let decision = json!({"decision": "approve", "approval_id": first.approval, "comment": "  "});
    for _ in 0..2 {
        let mut request = v1(
            &member,
            Method::POST,
            &format!("/v1/runs/{run}/approvals/decision"),
            Some(decision.clone()),
        );
        request
            .headers_mut()
            .insert("idempotency-key", "once".parse().unwrap());
        let (status, _, body) = send(&router, request).await;
        assert_eq!(status, StatusCode::OK);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["comment"], Value::Null, "{body}");
    }
    assert_eq!(approved(), 1, "a replay is not a second decision");
    let (status, ..) = send(
        &router,
        ui_form(
            &member,
            &format!("/ui/runs/{}/decision", second.run),
            &format!("decision=approve&approval_id={}", second.approval),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(approved(), 2);

    // Phase 1 Web UI run-start & work-item parity checks:
    // Local file path / loopback rejected with 422; backlog mode rejects inline YAML with 422.
    problem(
        &router,
        ui_form(
            &admin,
            "/ui/runs",
            &format!(
                "mode=run&repo_url={}&base_commit_sha={}&prompt=hi&workflow_id={}",
                encode("/etc/passwd"),
                "a".repeat(40),
                f.workflow
            ),
        ),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    problem(
        &router,
        ui_form(
            &admin,
            "/ui/runs",
            &format!(
                "enqueue_backlog=1&repository_id={}&prompt=hi&workflow_yaml={}",
                Uuid::new_v4(),
                encode(YAML)
            ),
        ),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    // Cross-tenant work item fetch returns 404 on both /v1 and /ui.
    let missing_item = Uuid::new_v4();
    both(
        &router,
        StatusCode::NOT_FOUND,
        v1(
            &admin,
            Method::GET,
            &format!("/v1/work-items/{missing_item}"),
            None,
        ),
        ui_get(&admin, &format!("/ui/work-items/{missing_item}")),
    )
    .await;

    // Schedules share the /v1 DTO validation and tenant scoping.
    let missing_schedule = format!("/v1/schedules/{}", Uuid::new_v4());
    both(
        &router,
        StatusCode::NOT_FOUND,
        v1(&admin, Method::DELETE, &missing_schedule, None),
        ui_form(
            &admin,
            &format!("/ui{}/delete", &missing_schedule["/v1".len()..]),
            "",
        ),
    )
    .await;

    let mcp = &f.mcp;
    for action in ["clear-oauth", "delete"] {
        let (status, headers, _) = send(
            &router,
            ui_form(&admin, &format!("/ui/mcp-servers/{mcp}/{action}"), ""),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{action}");
        let location = headers[header::LOCATION].to_str().unwrap();
        let (status, _, page) = send(&router, ui_get(&admin, location)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            String::from_utf8_lossy(&page).contains("revoke the OAuth grant"),
            "{action}"
        );
    }
}
