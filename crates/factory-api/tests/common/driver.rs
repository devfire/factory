//! Spec-driven requests against a seeded deployment, shared by the
//! conformance sweep and other API suites.

#![allow(clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, header};
use factory_api::ApiState;
use factory_api::mcp_engine::McpOAuth;
use factory_api::middleware::LoginRateLimiter;
use factory_core::identity::{ExternalIdentity, GroupSync, IdentityStore, NewSession, TenantRole};
use factory_core::llm_crypto::{SecretEncryption, generate_keypair};
use factory_core::local_auth::hash_password;
use factory_core::mcp_oauth::OperatorOAuthClientRegistry;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use super::conformance::Operation;
use super::fakes::{FakeEngine, FakeForge};

pub const PASSWORD: &str = "correct horse battery";
pub const WEBHOOK_SECRET: &str = "test-github-webhook-secret-32bytes";
pub const WORKFLOW: &str =
    "version: \"1\"\nname: sweep\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

/// Signs a raw webhook payload using `WEBHOOK_SECRET` in `sha256=<hex>` format.
pub fn sign_github_webhook(body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, WEBHOOK_SECRET.as_bytes());
    let tag = ring::hmac::sign(&key, body);
    format!("sha256={}", hex::encode(tag.as_ref()))
}

/// A request as the sweep sends it: a JSON body unless `raw` replaces it.
#[derive(Clone)]
pub struct Call {
    pub method: Method,
    pub uri: String,
    pub token: Option<String>,
    pub body: Option<String>,
    pub headers: Vec<(&'static str, String)>,
}

impl Call {
    pub fn new(method: Method, uri: impl Into<String>, token: &str) -> Self {
        Self {
            method,
            uri: uri.into(),
            token: Some(token.to_owned()),
            body: None,
            headers: Vec::new(),
        }
    }

    pub async fn send(&self, router: &Router) -> (u16, Value) {
        let mut req = Request::builder()
            .method(self.method.clone())
            .uri(&self.uri)
            .extension(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 40_000))));
        if let Some(token) = &self.token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if self.body.is_some() && !self.headers.iter().any(|(n, _)| *n == "content-type") {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        if !self.headers.iter().any(|(n, _)| *n == "idempotency-key") {
            req = req.header("idempotency-key", Uuid::new_v4().to_string());
        }
        for (name, value) in &self.headers {
            req = req.header(*name, value);
        }
        let body = self.body.clone().map_or_else(Body::empty, Body::from);
        let res = router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status().as_u16();
        // Event streams never end; nothing below needs their body.
        let bytes = if res
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == "text/event-stream")
        {
            Vec::new()
        } else {
            to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec()
        };
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

/// A body that passes validation, so a request reaches the check under test.
/// Every operation with a request body needs one.
pub fn valid_body(operation_id: &str) -> Value {
    let id = Uuid::new_v4();
    match operation_id {
        "device_token" => json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": "unknown",
        }),
        "local_token" => json!({ "username": "admin", "password": PASSWORD }),
        "switch_tenant" => json!({ "slug": "no-such-tenant" }),
        "patch_llm_provider" | "patch_mcp_server" | "update_intake_rule" | "update_schedule" => {
            json!({ "enabled": true })
        }
        "enroll_llm_provider" => json!({ "config": {
            "role_arn": "arn:aws:iam::123456789012:role/factory",
            "region": "us-east-1",
        }}),
        "create_local_user" => json!({ "username": "carol", "password": PASSWORD }),
        "reset_local_password" => json!({ "password": PASSWORD }),
        "create_mcp_server" => json!({
            "name": "sweep", "transport": "http",
            "endpoint_url": "https://mcp.example.com/mcp", "auth_mode": "none",
        }),
        "change_password" => {
            json!({ "current_password": PASSWORD, "new_password": "another long passphrase" })
        }
        "create_repository" => json!({ "connection_id": id, "name": "app" }),
        "create_repositories_bulk" => json!({ "connection_id": id, "names": ["app"] }),
        "update_repository" => json!({ "environment": {} }),
        "create_run" => json!({
            "repo_url": "https://github.com/org/repo.git",
            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "prompt": "sweep",
            "workflow_yaml": WORKFLOW,
        }),
        "decide_approval" => json!({ "approval_id": id, "decision": "approve" }),
        "create_skill" | "parse_skill" => json!({
            "markdown": "---\nname: sweep\ndescription: Sweep.\n---\nBody.\n"
        }),
        "patch_skill" => json!({ "description": "Sweep." }),
        "add_member" => json!({ "provider": "github", "subject": "999999", "role": "member" }),
        "update_member" => json!({ "role": "member" }),
        "create_workflow" | "create_workflow_revision" | "validate_workflow" => {
            json!({ "workflow_yaml": WORKFLOW })
        }
        "convert_workflow" => json!({ "yaml": WORKFLOW }),
        "update_workflow" => json!({ "description": "sweep" }),
        "put_trace_settings" => json!({ "retention_days": 30 }),
        "create_trace_destination" => json!({
            "name": "sweep", "endpoint": "https://collector.example.com:4318",
        }),
        "update_trace_destination" => json!({ "enabled": false }),
        "replace_workflow_llm_bindings" => json!({ "llm_provider_ids": [] }),
        "replace_workflow_mcp_bindings" => json!({ "bindings": [] }),
        "bind_workflow_mcp_server" => json!({}),
        "create_work_item" => json!({
            "repository_id": id,
            "workflow_id": id,
            "title": "sweep item",
            "prompt": "sweep prompt",
        }),
        "update_work_item" => json!({ "priority": "high" }),
        "create_intake_rule" => json!({
            "name": "sweep-rule",
            "repository_id": id,
            "workflow_id": id,
            "filter": { "kind": "github_issue_labeled", "label": "factory" },
        }),
        "create_schedule" => json!({
            "name": "sweep-schedule",
            "repository_id": id,
            "workflow_id": id,
            "cron_expr": "0 3 * * *",
            "prompt": "sweep prompt",
        }),
        "github_webhook" => json!({
            "action": "labeled",
            "installation": { "id": 1 },
            "repository": { "id": 1 },
            "sender": { "id": 1, "login": "alice", "type": "User" },
            "issue": { "id": 1, "number": 1, "title": "Sweep" },
            "label": { "name": "factory" },
        }),
        other => panic!("no example request body for `{other}`; add one"),
    }
}

/// `op` with its path filled in, taking a distinct id per UUID path
/// segment (in path order) from `ids`.
///
/// Cross-tenant checks need every segment to name an object that exists in
/// the foreign tenant; a single repeated id would make a nested segment
/// name the wrong kind of object, so the 404 could come from the nested
/// lookup instead of the tenant filter under test.
pub fn call_with_ids(
    op: &Operation<'_>,
    token: &str,
    tenant: Uuid,
    user: Uuid,
    ids: &[Uuid],
) -> Call {
    fill_path(op, token, tenant, user, &mut ids.iter().copied())
}

/// `op` with its path filled in: `tenant`/`user` for those ids, `id` for the
/// other UUIDs.
pub fn call(op: &Operation<'_>, token: &str, tenant: Uuid, user: Uuid, id: Uuid) -> Call {
    fill_path(op, token, tenant, user, &mut std::iter::repeat_n(id, 16))
}

fn fill_path(
    op: &Operation<'_>,
    token: &str,
    tenant: Uuid,
    user: Uuid,
    ids: &mut impl Iterator<Item = Uuid>,
) -> Call {
    let uri = op
        .path
        .split('/')
        .map(|segment| match segment {
            "{tenant_id}" => tenant.to_string(),
            "{user_id}" => user.to_string(),
            "{username}" => "nobody".to_owned(),
            "{sha256}" => "0".repeat(64),
            // Only Bedrock enrolls; only OpenRouter logs in interactively.
            "{kind}" if op.id == "authorize_llm_provider" => "openrouter".to_owned(),
            "{kind}" => "bedrock".to_owned(),
            "{revision}" => "1".to_owned(),
            "{log_id}" => "input".to_owned(),
            s if s.starts_with('{') => ids
                .next()
                .expect("not enough ids for UUID path segments")
                .to_string(),
            s => s.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/");
    let query = if op.id == "resolve_repository_ref" {
        "?ref=main"
    } else {
        ""
    };
    let mut call = Call::new(op.method.clone(), format!("{uri}{query}"), token);
    if !op.value["requestBody"].is_null() {
        call.body = Some(valid_body(op.id).to_string());
    }
    if op.id == "github_webhook" {
        let raw = call.body.as_deref().unwrap_or("{}").as_bytes();
        call.token = None;
        call.headers = vec![
            ("x-github-delivery", Uuid::new_v4().to_string()),
            ("x-github-event", "issues".to_owned()),
            ("x-hub-signature-256", sign_github_webhook(raw)),
        ];
    }
    call
}

pub fn documents(op: &Operation<'_>, status: u16) -> bool {
    !op.value["responses"][status.to_string()].is_null()
}

pub struct World {
    pub state: ApiState,
    pub router: Router,
    pub pool: PgPool,
    /// The local operator, owner of its personal tenant.
    pub admin: String,
    pub admin_user: Uuid,
    pub admin_tenant: Uuid,
    /// A `member` of an organisation tenant.
    pub member: String,
    pub member_user: Uuid,
    pub member_tenant: Uuid,
}

pub async fn world(pool: PgPool, configure: impl FnOnce(&mut ApiState)) -> World {
    let store = super::pg_store(pool.clone());
    let mut state = super::api_state_pg(store.clone(), false).await;
    state.config.local_login_enabled = true;
    state.config.oidc_issuer = Some("https://factory.example.com".to_owned());
    state.config.local_operator = Some("admin".to_owned());
    state.config.login_limiter = LoginRateLimiter::new(1000, Vec::new());
    state.config.github_webhook_secret =
        Some(secrecy::SecretString::from(WEBHOOK_SECRET.to_owned()));
    let (public_key, _) = generate_keypair();
    state.set_secret_sealer(Some(
        SecretEncryption::from_base64("v1", &public_key).unwrap(),
    ));
    state.set_mcp_oauth(Some(McpOAuth::with_engine(
        store.clone(),
        Arc::new(FakeEngine),
        Arc::new(OperatorOAuthClientRegistry::empty()),
    )));
    state.set_forge(Some(Arc::new(FakeForge)));
    configure(&mut state);
    let router = super::build_router(state.clone());

    store
        .upsert_local_user(
            "admin",
            &hash_password(PASSWORD).unwrap(),
            super::fixed_now(),
        )
        .await
        .unwrap();
    let mut login = Call::new(Method::POST, "/auth/local/token", "");
    login.token = None;
    login.body = Some(valid_body("local_token").to_string());
    let (status, body) = login.send(&router).await;
    assert_eq!(status, 200, "{body}");
    let admin = body["access_token"].as_str().unwrap().to_owned();
    let (_, me) = Call::new(Method::GET, "/v1/me", &admin).send(&router).await;
    let admin_user = me["user_id"].as_str().unwrap().parse().unwrap();
    let admin_tenant = me["tenant_id"].as_str().unwrap().parse().unwrap();

    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "333".to_owned(),
                login: "mallory".to_owned(),
                email: None,
            },
            &[GroupSync {
                external_group_id: "9000".to_owned(),
                name: "acme".to_owned(),
                role: TenantRole::Member,
            }],
            super::fixed_now(),
        )
        .await
        .unwrap();
    let member_tenant = outcome
        .memberships
        .iter()
        .find(|m| m.kind == "group")
        .unwrap()
        .tenant_id;
    let member = "member-secret-token-12345678".to_owned();
    store
        .create_session(&NewSession {
            token_sha256: factory_api::auth::hash_session_token(&member),
            user_id: outcome.user_id,
            tenant_id: member_tenant,
            kind: factory_core::identity::SessionKind::Cli,
            expires_at: super::fixed_now() + chrono::Duration::days(1),
            created_at: super::fixed_now(),
        })
        .await
        .unwrap();

    World {
        state,
        router,
        pool,
        admin,
        admin_user,
        admin_tenant,
        member,
        member_user: outcome.user_id,
        member_tenant,
    }
}
