#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use factory_api::mcp_oauth_client::{
    HttpMcpTokenRefresher, McpOAuthHttpClient, exchange_authorization_code, register_dynamic_client,
};
use factory_core::egress::EgressNetworkPolicy;
use factory_core::error::McpStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::McpServerId;
use factory_core::mcp::{
    McpAdminStore, McpAuthMode, McpAuthStatus, McpEndpointUrl, McpServerName, McpServerPatch,
    McpServerRecord, NewMcpServer, WorkflowMcpBinding,
};
use factory_core::mcp_oauth::{
    McpRefreshError, McpTokenRefreshRequest, McpTokenRefresher, OperatorOAuthClientRegistry,
    TokenEndpointAuthMethod,
};
use secrecy::SecretString;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ---------- Fake admin store ----------
#[derive(Default)]
struct FakeMcp {
    servers: Mutex<HashMap<Uuid, McpServerRecord>>,
    bindings: Mutex<Vec<WorkflowMcpBinding>>,
    last_patch_resets: Mutex<Option<bool>>,
    clear_calls: Mutex<u32>,
}
fn record(auth: &AuthContext, new: &NewMcpServer) -> McpServerRecord {
    McpServerRecord {
        id: new.id,
        tenant_id: auth.tenant_id,
        name: new.name.clone(),
        transport: new.transport,
        endpoint_url: new.endpoint_url.clone(),
        auth_mode: new.auth_mode,
        auth_status: match new.auth_mode {
            McpAuthMode::None => McpAuthStatus::NotRequired,
            McpAuthMode::OAuth2 => McpAuthStatus::PendingAuth,
        },
        oauth_metadata: None,
        oauth_scopes: new.oauth_scopes.clone(),
        oauth_client_profile: new.oauth_client_profile.clone(),
        secret_encrypted: Some(vec![1, 2, 3]),
        key_id: Some("k1".into()),
        token_expires_at: None,
        has_refresh_token: true,
        token_generation: 3,
        oauth_config_generation: 0,
        refresh_lease_until: None,
        last_auth_error: None,
        enabled: true,
        connected_by_user_id: Some(auth.user_id),
        created_by_user_id: Some(auth.user_id),
        connected_at: None,
        created_at: common::fixed_now(),
        updated_at: common::fixed_now(),
    }
}
#[async_trait]
impl McpAdminStore for FakeMcp {
    async fn create_mcp_server(
        &self,
        auth: &AuthContext,
        new: &NewMcpServer,
        _now: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        let r = record(auth, new);
        self.servers
            .lock()
            .unwrap()
            .insert(r.id.as_uuid(), r.clone());
        Ok(r)
    }
    async fn get_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
    ) -> Result<Option<McpServerRecord>, McpStoreError> {
        Ok(self
            .servers
            .lock()
            .unwrap()
            .values()
            .find(|r| r.id == id && r.tenant_id == auth.tenant_id)
            .cloned())
    }
    async fn list_mcp_servers(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<McpServerRecord>, McpStoreError> {
        Ok(self
            .servers
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.tenant_id == auth.tenant_id)
            .cloned()
            .collect())
    }
    async fn patch_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        patch: &McpServerPatch,
        _now: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        let mut g = self.servers.lock().unwrap();
        let r = g
            .values_mut()
            .find(|r| r.id == id && r.tenant_id == auth.tenant_id)
            .ok_or(McpStoreError::McpServerNotFound(id.as_uuid()))?;
        // Mirror the real store: OAuth resets only on an actual change.
        let resets = patch
            .endpoint_url
            .as_ref()
            .is_some_and(|v| v != &r.endpoint_url)
            || patch.transport.is_some_and(|v| v != r.transport)
            || patch
                .oauth_client_profile
                .as_ref()
                .is_some_and(|v| v != &r.oauth_client_profile);
        *self.last_patch_resets.lock().unwrap() = Some(resets);
        if let Some(v) = &patch.name {
            r.name = v.clone();
        }
        if let Some(v) = &patch.endpoint_url {
            r.endpoint_url = v.clone();
        }
        if let Some(v) = patch.transport {
            r.transport = v;
        }
        if let Some(v) = &patch.oauth_client_profile {
            r.oauth_client_profile.clone_from(v);
        }
        if let Some(v) = &patch.oauth_scopes {
            r.oauth_scopes.clone_from(v);
        }
        if let Some(v) = patch.enabled {
            r.enabled = v;
        }
        Ok(r.clone())
    }
    async fn delete_mcp_server(
        &self,
        _auth: &AuthContext,
        id: McpServerId,
        _now: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        Ok(self.servers.lock().unwrap().remove(&id.as_uuid()).is_some())
    }
    async fn clear_mcp_oauth_tokens(
        &self,
        _auth: &AuthContext,
        _id: McpServerId,
        _now: DateTime<Utc>,
    ) -> Result<(), McpStoreError> {
        *self.clear_calls.lock().unwrap() += 1;
        Ok(())
    }
    async fn list_workflow_mcp_bindings(
        &self,
        _auth: &AuthContext,
        wf: Uuid,
    ) -> Result<Vec<WorkflowMcpBinding>, McpStoreError> {
        Ok(self
            .bindings
            .lock()
            .unwrap()
            .iter()
            .filter(|b| b.workflow_id == wf)
            .cloned()
            .collect())
    }
    async fn bind_workflow_mcp_server(
        &self,
        auth: &AuthContext,
        wf: Uuid,
        sid: McpServerId,
        tools: Option<Vec<String>>,
        _now: DateTime<Utc>,
    ) -> Result<WorkflowMcpBinding, McpStoreError> {
        factory_core::mcp::validate_binding_ceiling(tools.as_deref())?;
        let name = self
            .get_mcp_server(auth, sid)
            .await?
            .ok_or(McpStoreError::McpServerNotFound(sid.as_uuid()))?
            .name
            .as_str()
            .to_owned();
        let b = WorkflowMcpBinding {
            workflow_id: wf,
            mcp_server_id: sid,
            name,
            allowed_tools: tools,
        };
        self.bindings.lock().unwrap().push(b.clone());
        Ok(b)
    }
    async fn unbind_workflow_mcp_server(
        &self,
        _auth: &AuthContext,
        wf: Uuid,
        sid: McpServerId,
        _now: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        let mut g = self.bindings.lock().unwrap();
        let before = g.len();
        g.retain(|b| !(b.workflow_id == wf && b.mcp_server_id == sid));
        Ok(g.len() != before)
    }
    async fn replace_workflow_mcp_bindings(
        &self,
        _auth: &AuthContext,
        wf: Uuid,
        bindings: &[WorkflowMcpBinding],
        _now: DateTime<Utc>,
    ) -> Result<Vec<WorkflowMcpBinding>, McpStoreError> {
        for b in bindings {
            factory_core::mcp::validate_binding_ceiling(b.allowed_tools.as_deref())?;
        }
        let mut g = self.bindings.lock().unwrap();
        g.retain(|b| b.workflow_id != wf);
        g.extend(bindings.iter().cloned());
        Ok(bindings.to_vec())
    }
}

fn state(fake: Arc<FakeMcp>) -> factory_api::ApiState {
    let pg = common::lazy_store();
    let mut deps = common::api_state_deps(
        pg,
        false,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    deps.mcp_store = fake;
    factory_api::ApiState::new(deps)
}

async fn req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut b = Request::builder().method(method).uri(uri).header(
        header::AUTHORIZATION,
        format!("Bearer {}", common::ALICE_TOKEN),
    );
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
        },
    )
}

fn create_body() -> serde_json::Value {
    serde_json::json!({"name":"github-mcp","transport":"http","endpoint_url":"https://example.com/mcp","auth_mode":"oauth2"})
}

#[tokio::test]
async fn mcp_crud_clear_and_redaction() {
    let fake = Arc::new(FakeMcp::default());
    let app = common::build_router(state(fake.clone()));
    let (st, v) = req(&app, "POST", "/v1/mcp-servers", Some(create_body())).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    assert_eq!(v["auth_status"], "pending_auth");
    assert_eq!(v["has_secret"], true);
    let text = v.to_string();
    assert!(
        !text.contains("secret_encrypted")
            && !text.contains("token_generation")
            && !text.contains("key_id"),
        "{text}"
    );
    let (st, v) = req(&app, "GET", "/v1/mcp-servers", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["mcp_servers"].as_array().unwrap().len(), 1);
    for (name, expected) in [("github-mcp", 1), ("github", 0)] {
        let (st, v) = req(&app, "GET", &format!("/v1/mcp-servers?name={name}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            v["mcp_servers"].as_array().unwrap().len(),
            expected,
            "{name}"
        );
    }
    let (st, _) = req(&app, "GET", "/v1/mcp-servers?bogus=1", None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v) = req(
        &app,
        "POST",
        &format!("/v1/mcp-servers/{id}/clear-oauth"),
        Some(serde_json::json!({})),
    )
    .await;
    // POST with empty json body: handler takes no body, axum ignores? body unused.
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        v["revoke_instruction"]
            .as_str()
            .unwrap()
            .contains("did not call provider revocation")
    );
    assert_eq!(*fake.clear_calls.lock().unwrap(), 1);
    let (st, _) = req(&app, "DELETE", &format!("/v1/mcp-servers/{id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = req(&app, "GET", &format!("/v1/mcp-servers/{id}"), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mcp_create_validation_422_and_unknown_field() {
    let app = common::build_router(state(Arc::new(FakeMcp::default())));
    let (st, _) = req(&app, "POST", "/v1/mcp-servers", Some(serde_json::json!({"name":"bad name!","transport":"http","endpoint_url":"https://example.com/mcp","auth_mode":"oauth2"}))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _) = req(&app, "POST", "/v1/mcp-servers", Some(serde_json::json!({"name":"ok","transport":"stdio","endpoint_url":"https://example.com/mcp","auth_mode":"none"}))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _) = req(&app, "POST", "/v1/mcp-servers", Some(serde_json::json!({"name":"ok","transport":"http","endpoint_url":"http://example.com/mcp","auth_mode":"none"}))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _) = req(&app, "POST", "/v1/mcp-servers", Some(serde_json::json!({"name":"ok","transport":"http","endpoint_url":"https://example.com/mcp","auth_mode":"none","bogus":1}))).await;
    assert!(
        st == StatusCode::BAD_REQUEST || st == StatusCode::UNPROCESSABLE_ENTITY,
        "{st}"
    );
}

// This test asserts the flag the fake computes for a patch; it does not
// prove the PostgreSQL store behaves the same. The real-store coverage
// lives in `crates/factory-store-pg/tests/mcp_pg.rs`
// (`pg_mcp_tenant_isolation_patch_and_scopes`).
#[tokio::test]
async fn patch_scopes_only_does_not_reset_but_endpoint_does() {
    let fake = Arc::new(FakeMcp::default());
    let app = common::build_router(state(fake.clone()));
    let (_, v) = req(&app, "POST", "/v1/mcp-servers", Some(create_body())).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let (st, v) = req(
        &app,
        "PATCH",
        &format!("/v1/mcp-servers/{id}"),
        Some(serde_json::json!({"oauth_scopes":"repo"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(*fake.last_patch_resets.lock().unwrap(), Some(false));
    let (st, _) = req(
        &app,
        "PATCH",
        &format!("/v1/mcp-servers/{id}"),
        Some(serde_json::json!({"endpoint_url":"https://other.example/mcp"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(*fake.last_patch_resets.lock().unwrap(), Some(true));
}

#[tokio::test]
async fn binding_ceiling_422_and_bind_flow() {
    let fake = Arc::new(FakeMcp::default());
    let app = common::build_router(state(fake.clone()));
    let (_, v) = req(&app, "POST", "/v1/mcp-servers", Some(create_body())).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let wf = Uuid::new_v4();
    let (st, v) = req(
        &app,
        "POST",
        &format!("/v1/workflows/{wf}/mcp-servers/{id}"),
        Some(serde_json::json!({"allowed_tools":[]})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (st, _) = req(
        &app,
        "POST",
        &format!("/v1/workflows/{wf}/mcp-servers/{id}"),
        Some(serde_json::json!({"allowed_tools":["bad tool!"]})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, v) = req(
        &app,
        "POST",
        &format!("/v1/workflows/{wf}/mcp-servers/{id}"),
        Some(serde_json::json!({"allowed_tools":["get_issue"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert_eq!(v["allowed_tools"][0], "get_issue");
    let (st, v) = req(
        &app,
        "GET",
        &format!("/v1/workflows/{wf}/mcp-servers"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["bindings"].as_array().unwrap().len(), 1);
    let (st, _) = req(
        &app,
        "DELETE",
        &format!("/v1/workflows/{wf}/mcp-servers/{id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}

// ---------- OAuth client (wiremock) ----------
fn test_client(server: &MockServer) -> McpOAuthHttpClient {
    let addr: SocketAddr = *server.address();
    let mut overrides = HashMap::new();
    overrides.insert(("127.0.0.1".to_owned(), addr.port()), addr);
    McpOAuthHttpClient::with_test_overrides(EgressNetworkPolicy::default(), overrides)
}

#[tokio::test]
async fn dcr_rejects_secret_and_non_none_and_accepts_public() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(path("/register"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({"client_id":"c1","client_secret":"s","token_endpoint_auth_method":"none"})))
        .mount(&server).await;
    let client = test_client(&server);
    let url = url::Url::parse(&format!("{}/register", server.uri())).unwrap();
    let err = register_dynamic_client(
        &client,
        &url,
        "https://factory.example/auth/mcp/callback",
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("client_secret"), "{err}");

    let server2 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(serde_json::json!({"client_id":"c1"})),
        )
        .mount(&server2)
        .await;
    let client2 = test_client(&server2);
    let url2 = url::Url::parse(&format!("{}/register", server2.uri())).unwrap();
    assert!(
        register_dynamic_client(&client2, &url2, "https://x/cb", None)
            .await
            .is_err()
    );

    let server3 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(201).set_body_json(
            serde_json::json!({"client_id":"c1","token_endpoint_auth_method":"none"}),
        ))
        .mount(&server3)
        .await;
    let ok = register_dynamic_client(
        &test_client(&server3),
        &url::Url::parse(&format!("{}/register", server3.uri())).unwrap(),
        "https://x/cb",
        None,
    )
    .await
    .unwrap();
    assert_eq!(ok.client_id, "c1");
}

#[tokio::test]
async fn github_profile_short_circuit_and_exchange_200_error() {
    let server = MockServer::start().await;
    // No PRM/AS metadata mounted: profile endpoints must short-circuit discovery.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"error":"bad_verification_code","error_description":"expired"}),
        ))
        .mount(&server)
        .await;
    let registry = OperatorOAuthClientRegistry::parse(&serde_json::json!([{
        "profile":"github","issuer":"https://github.com/login/oauth",
        "authorization_endpoint":"https://github.com/login/oauth/authorize",
        "token_endpoint":"https://github.com/login/oauth/access_token",
        "client_id":"cid","client_secret":"shh","token_endpoint_auth_method":"client_secret_post","send_scopes":false
    }]).to_string()).unwrap();
    let profile = registry.by_profile("github").unwrap();
    // Short-circuit: no PRM/AS on the wiremock server, yet plan succeeds from profile endpoints.
    let endpoint = url::Url::parse(&format!("{}/mcp", server.uri())).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &test_client(&server),
        &endpoint,
        Some(profile),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        plan.authorization_endpoint,
        "https://github.com/login/oauth/authorize"
    );
    assert_eq!(plan.issuer, "https://github.com/login/oauth");
    assert!(
        plan.scopes.is_none(),
        "send_scopes=false must omit scopes: {plan:?}"
    );
    // Endpoint on wiremock host; use inner resolver via plan through a fake https endpoint is
    // not possible, so assert profile exchange directly + scope rule.
    assert!(
        factory_core::mcp_oauth::resolve_oauth_scopes(Some(profile), None, None)
            .unwrap()
            .is_none()
    );
    let token_url = url::Url::parse(&format!("{}/token", server.uri())).unwrap();
    let err = exchange_authorization_code(
        &test_client(&server),
        &token_url,
        "code",
        "https://x/cb",
        "verifier",
        "cid",
        profile.client_secret.as_ref(),
        TokenEndpointAuthMethod::ClientSecretPost,
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("bad_verification_code"), "{err}");
    // Silence unused: profile endpoints are https in prod; here http test URL proves short-circuit data.
    assert_eq!(profile.issuer, "https://github.com/login/oauth");
    let _ = McpServerName::parse("github-mcp").unwrap();
}

#[tokio::test]
async fn discovery_prm_as_metadata_and_strict_profile_binding() {
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!("Bearer resource_metadata=\"{base}/prm\""),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/prm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"resource": format!("{base}/mcp"), "authorization_servers":[format!("{base}/as")], "scopes_supported":["read"]})))
        .mount(&server).await;
    Mock::given(method("GET")).and(path("/.well-known/oauth-authorization-server/as"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": format!("{base}/as"), "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "code_challenge_methods_supported":["S256"]})))
        .mount(&server).await;
    let client = test_client(&server);
    let endpoint = url::Url::parse(&format!("{base}/mcp")).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &client, &endpoint, None, None,
    )
    .await
    .unwrap();
    assert_eq!(plan.issuer, format!("{base}/as"));
    assert_eq!(plan.token_endpoint, format!("{base}/token"));
    assert_eq!(plan.scopes.as_deref(), Some("read"));
    // Strict binding: explicit GitHub profile issuer not in PRM authorization_servers -> fail closed.
    let registry = OperatorOAuthClientRegistry::parse(&serde_json::json!([{
        "profile":"github","issuer":"https://github.com/login/oauth",
        "authorization_endpoint":"https://github.com/login/oauth/authorize",
        "token_endpoint":"https://github.com/login/oauth/access_token",
        "client_id":"cid","client_secret":"shh","token_endpoint_auth_method":"client_secret_post"
    }]).to_string()).unwrap();
    let err = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &client,
        &endpoint,
        registry.by_profile("github"),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("not advertised"), "{err}");
}

#[tokio::test]
async fn discovery_omits_scope_when_only_as_lists_scopes() {
    // Issue #307.5: AS scopes_supported must not become the requested scope.
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!("Bearer resource_metadata=\"{base}/prm\""),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/prm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"resource": format!("{base}/mcp"), "authorization_servers":[format!("{base}/as")]})))
        .mount(&server).await;
    Mock::given(method("GET")).and(path("/.well-known/oauth-authorization-server/as"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": format!("{base}/as"), "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "code_challenge_methods_supported":["S256"], "scopes_supported":["openid","admin:write"]})))
        .mount(&server).await;
    let client = test_client(&server);
    let endpoint = url::Url::parse(&format!("{base}/mcp")).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &client, &endpoint, None, None,
    )
    .await
    .unwrap();
    assert_eq!(plan.scopes, None);
}

#[tokio::test]
async fn discovery_prefers_www_authenticate_scope_over_prm_scopes() {
    // Issue #522: a scope in WWW-Authenticate is the resource server's
    // own ask; it wins over PRM scopes_supported, and is used even when
    // the PRM lists no scopes at all.
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!("Bearer resource_metadata=\"{base}/prm\", scope=\"files:read files:write\""),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/prm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"resource": format!("{base}/mcp"), "authorization_servers":[format!("{base}/as")], "scopes_supported":["read"]})))
        .mount(&server).await;
    Mock::given(method("GET")).and(path("/.well-known/oauth-authorization-server/as"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": format!("{base}/as"), "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "code_challenge_methods_supported":["S256"]})))
        .mount(&server).await;
    let client = test_client(&server);
    let endpoint = url::Url::parse(&format!("{base}/mcp")).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &client, &endpoint, None, None,
    )
    .await
    .unwrap();
    assert_eq!(plan.scopes.as_deref(), Some("files:read files:write"));
}

#[tokio::test]
async fn discovery_accepts_root_prm_naming_origin() {
    // Issue #307.3: RFC 9728 root document names the origin, not the
    // full endpoint path; it must be accepted for a path endpoint.
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"resource": base, "authorization_servers":[format!("{base}/as")]}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/.well-known/oauth-authorization-server/as"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": format!("{base}/as"), "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "code_challenge_methods_supported":["S256"]})))
        .mount(&server).await;
    let endpoint = url::Url::parse(&format!("{base}/mcp")).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &test_client(&server),
        &endpoint,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(plan.resource, base);
}

#[tokio::test]
async fn discovery_tries_appended_oidc_url_for_path_issuer() {
    // Issue #307.2: an issuer with a path must also be tried appended
    // (`<issuer>/.well-known/openid-configuration`), per OIDC Discovery 1.0.
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!("Bearer resource_metadata=\"{base}/prm\""),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/prm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"resource": format!("{base}/mcp"), "authorization_servers":[format!("{base}/as")]})))
        .mount(&server).await;
    // Only the appended form is served; the inserted forms 404.
    Mock::given(method("GET")).and(path("/as/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": format!("{base}/as"), "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "code_challenge_methods_supported":["S256"]})))
        .mount(&server).await;
    let endpoint = url::Url::parse(&format!("{base}/mcp")).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &test_client(&server),
        &endpoint,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(plan.issuer, format!("{base}/as"));
    assert_eq!(plan.token_endpoint, format!("{base}/token"));
}

#[tokio::test]
async fn prm_does_not_select_operator_profile() {
    // Issue #309: a server's own PRM must not grant an operator profile. The
    // registry knows a profile whose issuer the PRM advertises, but without an
    // explicit admin selection the plan must come from discovery alone.
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!("Bearer resource_metadata=\"{base}/prm\""),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/prm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"resource": format!("{base}/mcp"), "authorization_servers":[format!("{base}/as")]})))
        .mount(&server).await;
    Mock::given(method("GET")).and(path("/.well-known/oauth-authorization-server/as"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": format!("{base}/as"), "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "code_challenge_methods_supported":["S256"], "authorization_response_iss_parameter_supported": true})))
        .mount(&server).await;
    let registry = OperatorOAuthClientRegistry::parse(&serde_json::json!([{
        "profile":"github","issuer": format!("{base}/as"),
        "authorization_endpoint":"https://auth.example/authorize",
        "token_endpoint":"https://auth.example/token",
        "client_id":"cid","client_secret":"shh","token_endpoint_auth_method":"client_secret_post"
    }]).to_string()).unwrap();
    assert!(registry.by_profile("github").is_some());
    let endpoint = url::Url::parse(&format!("{base}/mcp")).unwrap();
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &test_client(&server),
        &endpoint,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(plan.authorization_endpoint, format!("{base}/authorize"));
    assert_eq!(plan.token_endpoint, format!("{base}/token"));
    assert_eq!(plan.operator_profile, None);
    assert_eq!(plan.client_id, None);
    assert_eq!(
        plan.authorization_response_iss_parameter_supported,
        Some(true)
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "a fake server, not a product route"
)]
#[tokio::test]
async fn discovery_survives_endless_probe_body_and_html_metadata() {
    use axum::response::{Html, Sse, sse::Event};
    use axum::{Json, Router, routing::get};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let prm =
        serde_json::json!({"resource": format!("{base}/mcp"), "authorization_servers": [base]});
    let metadata = serde_json::json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "code_challenge_methods_supported": ["S256"],
    });
    let spa = || async { Html("<!doctype html><title>app</title>") };
    let app = Router::new()
        .route(
            "/mcp",
            get(|| async {
                Sse::new(futures_util::stream::pending::<Result<Event, std::io::Error>>())
            }),
        )
        .route("/.well-known/oauth-protected-resource/mcp", get(spa))
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || async move { Json(prm) }),
        )
        .route("/.well-known/oauth-authorization-server", get(spa))
        .route(
            "/.well-known/openid-configuration",
            get(move || async move { Json(metadata) }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });

    let client = McpOAuthHttpClient::with_test_overrides(
        EgressNetworkPolicy::default(),
        HashMap::from([(("127.0.0.1".to_owned(), addr.port()), addr)]),
    );
    let plan = factory_api::mcp_oauth_client::resolve_mcp_oauth_plan_for_url(
        &client,
        &url::Url::parse(&format!("{base}/mcp")).unwrap(),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(plan.token_endpoint, format!("{base}/token"));
}

#[tokio::test]
async fn exchange_success_preserves_has_refresh_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"access_token":"super-secret-access","expires_in":3600}),
        ))
        .mount(&server)
        .await;
    let url = url::Url::parse(&format!("{}/token", server.uri())).unwrap();
    let tok = exchange_authorization_code(
        &test_client(&server),
        &url,
        "code",
        "https://x/cb",
        "v",
        "cid",
        None,
        TokenEndpointAuthMethod::None,
        None,
    )
    .await
    .unwrap();
    assert!(!tok.has_refresh_token());
    assert!(tok.token_expires_at.is_some());
    assert!(!format!("{tok:?}").contains("super-secret-access"));
}

#[tokio::test]
async fn refresher_transient_on_transport_and_redacted_debug() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    // Pin https://example.com to the wiremock socket: TLS to a plain HTTP server
    // fails at transport level, which must classify Transient, never Rejected.
    let addr = server.address();
    let mut overrides = HashMap::new();
    overrides.insert(("example.com".to_owned(), 443u16), *addr);
    let client = McpOAuthHttpClient::with_test_overrides(EgressNetworkPolicy::default(), overrides);
    let refresher = HttpMcpTokenRefresher::new(client);
    let req = McpTokenRefreshRequest {
        token_endpoint: McpEndpointUrl::parse("https://example.com/token").unwrap(),
        client_id: "cid".into(),
        client_secret: None,
        token_endpoint_auth_method: TokenEndpointAuthMethod::None,
        refresh_token: SecretString::from("refresh-secret".to_owned()),
        resource: "https://example.com/mcp".into(),
    };
    assert!(!format!("{req:?}").contains("refresh-secret"));
    let err = refresher.refresh(&req).await.unwrap_err();
    assert!(matches!(err, McpRefreshError::Transient { .. }), "{err}");
}

#[tokio::test]
async fn production_oauth_client_refuses_ip_literals() {
    let client = McpOAuthHttpClient::new(EgressNetworkPolicy::default()).unwrap();
    let endpoint = url::Url::parse("https://[::ffff:127.0.0.1]/token").unwrap();
    let err = factory_api::mcp_oauth_client::exchange_authorization_code(
        &client,
        &endpoint,
        "code",
        "https://example.com/cb",
        "verifier",
        "id",
        None,
        factory_core::mcp_oauth::TokenEndpointAuthMethod::None,
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("egress blocked"), "{err}");
}
