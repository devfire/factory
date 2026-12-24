//! Success and domain-error outcomes that need resources to exist first:
//! the pairs no other suite reaches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::http::Method;
use common::driver::{Call, World, valid_body, world};
use factory_api::forge_connect;
use factory_api::mcp_engine::{McpOAuth, McpOAuthEngine, ResolvedMcpOAuth};
use factory_api::mcp_oauth_client::ExchangedTokens;
use factory_core::identity::AuthContext;
use factory_core::ids::{RelativeArtifactPath, StateName, WorkerId};
use factory_core::mcp::{McpOAuthMetadata, McpServerRecord};
use factory_core::mcp_oauth::OperatorOAuthClientRegistry;
use factory_core::model::ApprovalBinding;
use factory_core::ports::{
    ArtifactStore, CompleteTaskTransition, LeaseFence, NextRunAction, PutArtifactRequest,
    RunQueryStore, RunWorkerStore,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

async fn send(
    router: &Router,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
    expected: u16,
) -> Value {
    let mut request = Call::new(method.clone(), uri, token);
    request.body = body.map(|b| b.to_string());
    let (status, response) = request.send(router).await;
    assert_eq!(status, expected, "{method} {uri}: {response}");
    response
}

impl Scenario {
    async fn get(&self, uri: &str, expected: u16) -> Value {
        self.admin(Method::GET, uri, None, expected).await
    }

    async fn post(&self, uri: &str, body: Value, expected: u16) -> Value {
        self.admin(Method::POST, uri, Some(body), expected).await
    }

    async fn admin(&self, method: Method, uri: &str, body: Option<Value>, expected: u16) -> Value {
        send(&self.w.router, &self.w.admin, method, uri, body, expected).await
    }

    /// The admin's identity, for store calls no HTTP route makes.
    async fn auth(&self) -> AuthContext {
        self.w
            .state
            .identity_store
            .resolve_session(
                &factory_api::auth::hash_session_token(&self.w.admin),
                common::fixed_now(),
            )
            .await
            .unwrap()
            .unwrap()
            .context()
    }
}

struct Scenario {
    w: World,
}

async fn scenario(pool: PgPool) -> Scenario {
    Scenario {
        w: world(pool, |_| {}).await,
    }
}

fn id(value: &Value) -> String {
    value["id"].as_str().unwrap().to_owned()
}

fn workflow(name: &str) -> String {
    format!("version: \"1\"\nname: {name}\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n")
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn rejected_input(pool: PgPool) {
    let s = scenario(pool).await;
    let missing = Uuid::new_v4();
    let tenant = s.w.admin_tenant;
    for uri in [
        "/v1/repositories?limit=0".to_owned(),
        "/v1/runs?limit=0".to_owned(),
        format!("/v1/runs/{missing}/events?after_seq=-1"),
        format!("/v1/runs/{missing}/tasks/{missing}/logs/input?limit=0"),
        "/v1/workflows?limit=0".to_owned(),
        format!("/v1/workflows/snapshots/{}?limit=0", "0".repeat(64)),
        format!("/v1/workflows/{missing}/revisions?limit=0"),
    ] {
        s.get(&uri, 422).await;
    }
    let posts = [
        (
            "/v1/forge/connections/authorize".to_owned(),
            json!({ "account": "not an account" }),
        ),
        (
            "/v1/workflows".to_owned(),
            json!({ "workflow_yaml": "nope" }),
        ),
        (format!("/v1/tenants/{tenant}/memberships"), json!({})),
        (
            format!("/v1/runs/{missing}/approvals/decision"),
            json!({ "approval_id": missing, "decision": "reject", "feedback": " " }),
        ),
        (
            "/v1/local-users/NOT%20VALID/disable".to_owned(),
            json!(null),
        ),
        ("/v1/local-users/NOT%20VALID/enable".to_owned(), json!(null)),
    ];
    for (uri, body) in posts {
        let body = (!body.is_null()).then_some(body);
        s.admin(Method::POST, &uri, body, 422).await;
    }
    let other = [
        (
            Method::PUT,
            "/v1/local-users/nobody/password".to_owned(),
            json!({ "password": "x" }),
        ),
        (
            Method::PUT,
            "/v1/me/password".to_owned(),
            json!({ "current_password": common::driver::PASSWORD, "new_password": "x" }),
        ),
        (
            Method::PATCH,
            format!("/v1/tenants/{tenant}/memberships/{missing}"),
            json!({}),
        ),
        (
            Method::PUT,
            format!("/v1/workflows/{missing}/llm-providers"),
            json!({}),
        ),
        (
            Method::PUT,
            format!("/v1/workflows/{missing}/mcp-servers"),
            json!({}),
        ),
    ];
    for (method, uri, body) in other {
        s.admin(method, &uri, Some(body), 422).await;
    }
    s.post("/auth/local/token", json!({}), 422).await;

    let skill = id(&s.post("/v1/skills", valid_body("create_skill"), 201).await);
    s.get(&format!("/v1/skills/{skill}"), 200).await;
    let uri = format!("/v1/skills/{skill}");
    s.admin(
        Method::PATCH,
        &uri,
        Some(json!({ "markdown": "no front matter" })),
        422,
    )
    .await;

    // A connection that logs in by federation has nothing to log in to again.
    let provider = id(&s
        .post(
            "/v1/llm-providers/bedrock/enroll",
            valid_body("enroll_llm_provider"),
            200,
        )
        .await);
    s.admin(
        Method::POST,
        &format!("/v1/llm-providers/{provider}/relogin"),
        None,
        422,
    )
    .await;
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn mcp_servers(pool: PgPool) {
    let s = scenario(pool).await;
    let server = |name: &str, auth_mode: &str| {
        let mut body = valid_body("create_mcp_server");
        body["name"] = json!(name);
        body["auth_mode"] = json!(auth_mode);
        body
    };
    let first = id(&s.post("/v1/mcp-servers", server("one", "none"), 201).await);
    let second = id(&s
        .post("/v1/mcp-servers", server("two", "oauth2"), 201)
        .await);
    s.post("/v1/mcp-servers", server("one", "none"), 409).await;
    s.get(&format!("/v1/mcp-servers/{first}"), 200).await;
    let uri = format!("/v1/mcp-servers/{first}");
    s.admin(Method::PATCH, &uri, Some(json!({ "name": "two" })), 409)
        .await;
    s.admin(
        Method::PATCH,
        &uri,
        Some(json!({ "endpoint_url": "ftp://x" })),
        422,
    )
    .await;

    let mut state = s.w.state.clone();
    state.mcp_oauth = Some(McpOAuth::with_engine(
        common::pg_store(s.w.pool.clone()),
        Arc::new(UnreachableEngine),
        Arc::new(OperatorOAuthClientRegistry::empty()),
    ));
    let router = common::build_router(state);
    let uri = format!("/v1/mcp-servers/{second}/oauth/authorize");
    send(&router, &s.w.admin, Method::POST, &uri, None, 502).await;
}

/// An authorization server that answers no discovery.
struct UnreachableEngine;

#[async_trait]
impl McpOAuthEngine for UnreachableEngine {
    async fn resolve_plan(
        &self,
        _server: &McpServerRecord,
        _callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, String> {
        Err("discovery failed".to_owned())
    }

    async fn exchange(
        &self,
        _metadata: &McpOAuthMetadata,
        _code: &str,
        _redirect_uri: &str,
        _code_verifier: &str,
        _profile_secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, String> {
        Err("discovery failed".to_owned())
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn forge_and_repositories(pool: PgPool) {
    let s = scenario(pool).await;
    let started = s
        .post(
            "/v1/forge/connections/authorize",
            json!({ "account": "acme" }),
            200,
        )
        .await;
    let url = url::Url::parse(started["authorize_url"].as_str().unwrap()).unwrap();
    let (_, oauth_state) = url.query_pairs().find(|(k, _)| k == "state").unwrap();
    let connection = forge_connect::complete(&s.w.state, &s.auth().await, "admin", &oauth_state)
        .await
        .unwrap()
        .id
        .as_uuid();
    s.get("/v1/forge/connections", 200).await;

    let register = json!({ "connection_id": connection, "name": "app" });
    let mut state = s.w.state.clone();
    state.forge = None;
    let unconfigured = common::build_router(state);
    send(
        &unconfigured,
        &s.w.admin,
        Method::POST,
        "/v1/repositories",
        Some(register.clone()),
        503,
    )
    .await;
    let repository = id(&s.post("/v1/repositories", register.clone(), 201).await);
    s.post("/v1/repositories", register, 409).await;
    let uri = format!("/v1/repositories/{repository}");
    s.get(&uri, 200).await;
    s.get(&format!("{uri}/commit?ref=revoked"), 409).await;

    let body = json!({ "workflow_yaml": workflow("gone") });
    let created = s.post("/v1/workflows", body, 201).await;
    let archived = id(&created["workflow"]);
    s.admin(
        Method::DELETE,
        &format!("/v1/workflows/{archived}"),
        None,
        204,
    )
    .await;
    s.admin(
        Method::PATCH,
        &uri,
        Some(json!({ "default_workflow_id": archived })),
        409,
    )
    .await;

    // A repository limited to saved workflows refuses an inline one.
    s.admin(
        Method::PATCH,
        &uri,
        Some(json!({ "workflow_policy": "saved_only" })),
        200,
    )
    .await;
    let mut run = valid_body("create_run");
    run.as_object_mut().unwrap().remove("repo_url");
    run["repository_id"] = json!(repository);
    s.post("/v1/runs", run, 403).await;

    let uri = format!("/v1/forge/connections/{connection}");
    s.admin(Method::DELETE, &uri, None, 204).await;
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn workflows_and_bindings(pool: PgPool) {
    let s = scenario(pool).await;
    let keyed = |uri: &str, name: &str, key: &str| {
        let mut request = Call::new(Method::POST, uri, &s.w.admin);
        request.body = Some(json!({ "workflow_yaml": workflow(name) }).to_string());
        request.headers.push(("idempotency-key", key.to_owned()));
        request
    };
    let (status, created) = keyed("/v1/workflows", "one", "k1").send(&s.w.router).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(
        keyed("/v1/workflows", "one", "k1")
            .send(&s.w.router)
            .await
            .0,
        200
    );
    assert_eq!(
        keyed("/v1/workflows", "one", "k2")
            .send(&s.w.router)
            .await
            .0,
        409
    );
    let workflow_id = created["workflow"]["id"].as_str().unwrap().to_owned();

    let revisions = format!("/v1/workflows/{workflow_id}/revisions");
    assert_eq!(
        keyed(&revisions, "one", "r1").send(&s.w.router).await.0,
        201
    );
    assert_eq!(
        keyed(&revisions, "one", "r1").send(&s.w.router).await.0,
        200
    );
    s.post(
        &revisions,
        json!({ "workflow_yaml": workflow("one"), "expected_revision": 9 }),
        409,
    )
    .await;
    s.get(&revisions, 200).await;
    s.get(&format!("{revisions}/1"), 200).await;

    let mut connections = Vec::new();
    for _ in 0..2 {
        let connection = s
            .post(
                "/v1/llm-providers/bedrock/enroll",
                valid_body("enroll_llm_provider"),
                200,
            )
            .await;
        connections.push(id(&connection));
    }
    let llm = format!("/v1/workflows/{workflow_id}/llm-providers");
    let replace = |ids: &[String]| Some(json!({ "llm_provider_ids": ids }));
    s.admin(Method::PUT, &llm, replace(&connections[..1]), 200)
        .await;
    // One connection per provider kind.
    s.admin(Method::PUT, &llm, replace(&connections), 409).await;
    let uri = format!("{llm}/{}", connections[0]);
    s.admin(Method::DELETE, &uri, None, 204).await;
    let mcp = format!("/v1/workflows/{workflow_id}/mcp-servers");
    s.admin(Method::PUT, &mcp, Some(json!({ "bindings": [] })), 200)
        .await;

    s.admin(
        Method::DELETE,
        &format!("/v1/workflows/{workflow_id}"),
        None,
        204,
    )
    .await;
    let uri = format!("/v1/workflows/{workflow_id}");
    s.admin(
        Method::PATCH,
        &uri,
        Some(json!({ "description": "late" })),
        409,
    )
    .await;
}

/// Runs the first task of the only run to a plan awaiting approval.
async fn park_at_approval(s: &Scenario) -> (Uuid, Uuid, Uuid) {
    let store = common::pg_store(s.w.pool.clone());
    let auth = s.auth().await;
    let now = common::fixed_now();
    let claimed = store
        .claim_next_task(
            &WorkerId::parse("scenario").unwrap(),
            Duration::from_secs(60),
            now,
        )
        .await
        .unwrap()
        .expect("a ready task");
    let run = store.get_run(&auth, claimed.task.run_id).await.unwrap();
    let artifact = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                output_json: json!({ "exit_code": 0 }),
                output_revision: None,
                artifacts: Vec::new(),
                active_seconds_delta: 1,
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("WaitForApproval").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: artifact.id,
                        plan_sha256: artifact.sha256.clone(),
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Approve plan?".to_owned(),
                    timeout: Duration::from_secs(3600),
                },
            },
            now,
        )
        .await
        .unwrap();
    (
        run.id.as_uuid(),
        claimed.task.id.as_uuid(),
        artifact.id.as_uuid(),
    )
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn run_outputs_and_approval(pool: PgPool) {
    let s = scenario(pool).await;
    let mut body = valid_body("create_run");
    body["workflow_yaml"] = json!(include_str!("../../../examples/walking-skeleton.yaml"));
    s.post("/v1/runs", body, 201).await;
    let (run, task, artifact) = park_at_approval(&s).await;

    let base = format!("/v1/runs/{run}");
    let plan = s.get(&format!("{base}/plan"), 200).await;
    s.get(&base, 200).await;
    s.get(&format!("{base}/artifacts"), 200).await;
    s.get(&format!("{base}/artifacts/{artifact}"), 200).await;
    s.get(&format!("{base}/tasks/{task}/logs"), 200).await;
    for log in ["input", "output"] {
        s.get(&format!("{base}/tasks/{task}/logs/{log}"), 200).await;
    }

    let decision = json!({ "approval_id": plan["approval"]["id"], "decision": "approve" });
    let uri = format!("{base}/approvals/decision");
    // The creator may not approve its own run once someone else could.
    let members = format!("/v1/tenants/{}/memberships", s.w.admin_tenant);
    let add = json!({ "provider": "github", "subject": "333", "role": "member" });
    s.post(&members, add, 201).await;
    s.post(&uri, decision.clone(), 403).await;
    let member = format!("{members}/{}", s.w.member_user);
    let revoke = format!("{member}/revoke-sessions");
    s.admin(Method::POST, &revoke, None, 200).await;
    s.admin(Method::DELETE, &member, None, 200).await;
    s.post(&uri, decision, 200).await;
}

/// Waits until some query of this test's database is blocked on a lock.
async fn wait_until_blocked(pool: &PgPool) {
    let blocked = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), blocked)
        .await
        .expect("nothing blocked");
}

/// Sends `request` while `claim` holds the row it will update, applies `change`
/// behind its back, and returns how it answers.
async fn raced(s: &Scenario, request: Call, claim: &'static str, change: &'static str) -> u16 {
    let mut tx = s.w.pool.begin().await.unwrap();
    sqlx::query(claim).execute(&mut *tx).await.unwrap();
    let router = s.w.router.clone();
    let pending = tokio::spawn(async move { request.send(&router).await });
    wait_until_blocked(&s.w.pool).await;
    sqlx::query(change).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    pending.await.unwrap().0
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn concurrent_changes(pool: PgPool) {
    let s = scenario(pool).await;

    let mut change = Call::new(Method::PUT, "/v1/me/password", &s.w.admin);
    change.body = Some(valid_body("change_password").to_string());
    let status = raced(
        &s,
        change,
        "SELECT 1 FROM local_credentials FOR UPDATE",
        "UPDATE local_credentials SET password_hash = 'replaced'",
    )
    .await;
    assert_eq!(status, 409);

    // Signed out while switching tenant.
    let mut switch = Call::new(Method::POST, "/v1/auth/tenant/switch", &s.w.admin);
    switch.body = Some(json!({ "slug": s.w.admin_tenant.to_string() }).to_string());
    let status = raced(
        &s,
        switch,
        "SELECT 1 FROM sessions FOR UPDATE",
        "UPDATE sessions SET revoked_at = now()",
    )
    .await;
    assert_eq!(status, 403);
}
