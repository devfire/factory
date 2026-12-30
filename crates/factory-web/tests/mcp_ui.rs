#![allow(clippy::unwrap_used, clippy::expect_used)]
use factory_web::UiRoute;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, atomic::AtomicBool};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::mcp_oauth_client::ExchangedTokens;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck};
use factory_core::error::{
    LlmProviderStoreError, McpStoreError, RunStoreError, SharedStoreError, StoreError,
};
use factory_core::identity::{
    AuthContext, AuthenticatedIdentity, ExternalIdentity, IdentityError, IdentityProvider,
    IdentityStore, NewSession, ProviderKind, SessionKind, TenantRole,
};
use factory_core::identity_memory::InMemoryIdentityStore;
use factory_core::ids::McpServerId;
use factory_core::ids::{IdempotencyKey, Sha256Hex, WorkflowId};
use factory_core::llm_crypto::{
    SecretDecryptionRing, SecretEncryption, canonical_mcp_aad, generate_keypair,
};
use factory_core::llm_provider::{
    ConsumedLlmAuthRequest, LlmEnrollmentRegistry, LlmProviderBinding, LlmProviderConnection,
    LlmProviderPatch, LlmProviderStore, NewLlmAuthRequest, NewLlmProviderConnection, ReloginSecret,
};
use factory_core::mcp::{
    ConsumedMcpOAuthRequest, McpAdminStore, McpAuthMode, McpAuthStatus, McpEndpointUrl,
    McpOAuthFlowStore, McpOAuthMetadata, McpOAuthSecretBundle, McpServerName, McpServerPatch,
    McpServerRecord, McpTransport, NewMcpOAuthRequest, NewMcpServer, StoreMcpOAuthTokens,
    WorkflowMcpBinding,
};
use factory_core::mcp_oauth::{McpOperatorConfig, OperatorOAuthClientRegistry};
use factory_core::model::{
    CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome, RunSummary,
    UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail, WorkflowRevision,
    WorkflowRevisionSummary,
};
use factory_core::ports::{Clock, WorkflowStore};
use factory_store_pg::PgStore;
use secrecy::{ExposeSecret, SecretString};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

use factory_api::mcp_engine::{McpEngineError, McpOAuth, McpOAuthEngine, ResolvedMcpOAuth};
use factory_web::auth::{AuthState, BrowserFlowState, CsrfToken, csrf_token_for};
use factory_web::ui::mcp_servers::auth_status_copy;
use factory_web::{WebState, mcp_auth, ui};

const BROWSER: &str = "mcp-admin-browser-token-123456";
const PROFILE_SECRET: &str = "profile-secret-xyz";
const ACCESS: &str = "access-secret-xyz";

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap()
}
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        now()
    }
}
struct ReadyNow;
#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}
struct FakeProvider;
#[async_trait]
impl IdentityProvider for FakeProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Github
    }
    fn authorize_url(&self, _s: &str, _c: &str) -> Url {
        Url::parse("https://github.com/login/oauth/authorize").unwrap()
    }
    async fn authenticate(
        &self,
        _c: &str,
        _v: &str,
    ) -> Result<AuthenticatedIdentity, IdentityError> {
        Err(IdentityError::ExchangeFailed)
    }
}

#[derive(Default)]
struct FakeMcp {
    servers: Mutex<HashMap<Uuid, McpServerRecord>>,
    bindings: Mutex<Vec<WorkflowMcpBinding>>,
    requests: Mutex<HashMap<String, NewMcpOAuthRequest>>,
    admins: Mutex<HashSet<Uuid>>,
    stored: Mutex<Option<StoreMcpOAuthTokens>>,
    failing_list: Mutex<Option<&'static str>>,
}
impl FakeMcp {
    fn check_list(&self, list: &str) -> Result<(), SharedStoreError> {
        if *self.failing_list.lock().unwrap() == Some(list) {
            return Err(SharedStoreError::Backend {
                message: "database unavailable".to_owned(),
                source: None,
            });
        }
        Ok(())
    }
    fn insert(&self, r: McpServerRecord) {
        self.servers.lock().unwrap().insert(r.id.as_uuid(), r);
    }
}
fn record(auth: &AuthContext, name: &str, has_refresh: bool) -> McpServerRecord {
    McpServerRecord {
        id: McpServerId::new(),
        tenant_id: auth.tenant_id,
        name: McpServerName::parse(name)
            .unwrap_or_else(|_| McpServerName::parse("github-mcp").unwrap()),
        transport: McpTransport::Http,
        endpoint_url: McpEndpointUrl::parse("https://example.com/mcp").unwrap(),
        auth_mode: McpAuthMode::OAuth2,
        auth_status: McpAuthStatus::Connected,
        oauth_metadata: None,
        oauth_scopes: None,
        oauth_client_profile: Some("github".to_owned()),
        secret_encrypted: Some(vec![9]),
        key_id: Some("v1".to_owned()),
        token_expires_at: Some(now() + chrono::Duration::hours(8)),
        has_refresh_token: has_refresh,
        token_generation: 1,
        oauth_config_generation: 2,
        refresh_lease_until: None,
        last_auth_error: Some("<script>alert(1)</script>".to_owned()),
        enabled: true,
        connected_by_user_id: Some(auth.user_id),
        created_by_user_id: Some(auth.user_id),
        connected_at: Some(now()),
        created_at: now(),
        updated_at: now(),
    }
}
#[async_trait]
impl McpAdminStore for FakeMcp {
    async fn create_mcp_server(
        &self,
        auth: &AuthContext,
        new: &NewMcpServer,
        _n: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        let mut r = record(auth, new.name.as_str(), false);
        r.id = new.id;
        r.transport = new.transport;
        r.endpoint_url = new.endpoint_url.clone();
        r.auth_mode = new.auth_mode;
        r.auth_status = McpAuthStatus::PendingAuth;
        self.insert(r.clone());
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
        self.check_list("servers")?;
        let mut v: Vec<_> = self
            .servers
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.tenant_id == auth.tenant_id)
            .cloned()
            .collect();
        v.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        Ok(v)
    }
    async fn patch_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        patch: &McpServerPatch,
        _n: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        let mut g = self.servers.lock().unwrap();
        let r = g
            .values_mut()
            .find(|r| r.id == id && r.tenant_id == auth.tenant_id)
            .ok_or(McpStoreError::McpServerNotFound(id.as_uuid()))?;
        if let Some(v) = patch.enabled {
            r.enabled = v;
        }
        Ok(r.clone())
    }
    async fn delete_mcp_server(
        &self,
        _a: &AuthContext,
        id: McpServerId,
        _n: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        Ok(self.servers.lock().unwrap().remove(&id.as_uuid()).is_some())
    }
    async fn clear_mcp_oauth_tokens(
        &self,
        _a: &AuthContext,
        id: McpServerId,
        _n: DateTime<Utc>,
    ) -> Result<(), McpStoreError> {
        if let Some(r) = self.servers.lock().unwrap().get_mut(&id.as_uuid()) {
            r.secret_encrypted = None;
            r.auth_status = McpAuthStatus::PendingAuth;
        }
        Ok(())
    }
    async fn list_workflow_mcp_bindings(
        &self,
        _a: &AuthContext,
        wf: Uuid,
    ) -> Result<Vec<WorkflowMcpBinding>, McpStoreError> {
        self.check_list("bindings")?;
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
        _n: DateTime<Utc>,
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
        _a: &AuthContext,
        wf: Uuid,
        sid: McpServerId,
        _n: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        let mut g = self.bindings.lock().unwrap();
        let before = g.len();
        g.retain(|b| !(b.workflow_id == wf && b.mcp_server_id == sid));
        Ok(g.len() != before)
    }
    async fn replace_workflow_mcp_bindings(
        &self,
        _a: &AuthContext,
        wf: Uuid,
        bindings: &[WorkflowMcpBinding],
        _n: DateTime<Utc>,
    ) -> Result<Vec<WorkflowMcpBinding>, McpStoreError> {
        let mut g = self.bindings.lock().unwrap();
        g.retain(|b| b.workflow_id != wf);
        g.extend(bindings.iter().cloned());
        Ok(bindings.to_vec())
    }
}
#[async_trait]
impl McpOAuthFlowStore for FakeMcp {
    async fn create_mcp_oauth_request(
        &self,
        req: &NewMcpOAuthRequest,
    ) -> Result<(), McpStoreError> {
        self.requests
            .lock()
            .unwrap()
            .insert(req.state_sha256.clone(), req.clone());
        Ok(())
    }
    async fn consume_mcp_oauth_request(
        &self,
        auth: &AuthContext,
        hash: &str,
        now_: DateTime<Utc>,
    ) -> Result<Option<ConsumedMcpOAuthRequest>, McpStoreError> {
        let req = {
            let mut requests = self.requests.lock().unwrap();
            let own = requests
                .get(hash)
                .is_some_and(|r| r.tenant_id == auth.tenant_id && r.user_id == auth.user_id);
            own.then(|| requests.remove(hash)).flatten()
        };
        let Some(req) = req.filter(|r| r.expires_at > now_) else {
            return Ok(None);
        };
        if !self.admins.lock().unwrap().contains(&req.user_id) {
            return Ok(None);
        }
        Ok(Some(ConsumedMcpOAuthRequest {
            tenant_id: req.tenant_id,
            mcp_server_id: req.mcp_server_id,
            user_id: req.user_id,
            code_verifier: req.code_verifier,
            oauth_metadata: req.oauth_metadata,
            oauth_config_generation: req.oauth_config_generation,
        }))
    }
    async fn purge_expired_mcp_oauth_requests(
        &self,
        _n: DateTime<Utc>,
        _l: u32,
    ) -> Result<u64, McpStoreError> {
        Ok(0)
    }
    async fn store_mcp_oauth_tokens(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        tokens: &StoreMcpOAuthTokens,
        _n: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        let mut g = self.servers.lock().unwrap();
        let r = g
            .values_mut()
            .find(|r| r.id == id && r.tenant_id == auth.tenant_id)
            .ok_or(McpStoreError::McpServerNotFound(id.as_uuid()))?;
        if r.oauth_config_generation != tokens.expected_config_generation {
            return Err(McpStoreError::McpServerConfigChanged(id.as_uuid()));
        }
        *self.stored.lock().unwrap() = Some(tokens.clone());
        r.secret_encrypted = Some(tokens.secret_encrypted.clone());
        r.key_id = Some(tokens.key_id.clone());
        r.has_refresh_token = tokens.has_refresh_token;
        r.token_expires_at = tokens.token_expires_at;
        r.auth_status = McpAuthStatus::Connected;
        r.connected_by_user_id = Some(tokens.connected_by_user_id);
        Ok(r.clone())
    }
}
struct FakeEngine {
    seen_secret: Mutex<Option<String>>,
    seen_scope_meta: Mutex<Option<McpOAuthMetadata>>,
}
#[async_trait]
impl McpOAuthEngine for FakeEngine {
    async fn resolve_plan(
        &self,
        server: &McpServerRecord,
        _cb: &str,
    ) -> Result<ResolvedMcpOAuth, McpEngineError> {
        let meta = McpOAuthMetadata {
            issuer: Some("https://github.com/login/oauth".to_owned()),
            resource: Some(server.endpoint_url.to_string()),
            authorization_endpoint: Some("https://auth.example/authorize".to_owned()),
            token_endpoint: Some("https://auth.example/token".to_owned()),
            registration_endpoint: None,
            client_id: Some("cid".to_owned()),
            client_profile: Some("github".to_owned()),
            token_endpoint_auth_method: Some("client_secret_post".to_owned()),
            // send_scopes=false profile: scope must be omitted entirely.
            scopes_requested: None,
            scopes_granted: None,
            authorization_response_iss_parameter_supported: None,
            redirect_uri: None,
            dynamically_registered: false,
        };
        *self.seen_scope_meta.lock().unwrap() = Some(meta.clone());
        Ok(ResolvedMcpOAuth {
            metadata: meta,
            authorization_endpoint: "https://auth.example/authorize".to_owned(),
        })
    }
    async fn exchange(
        &self,
        _m: &McpOAuthMetadata,
        _code: &str,
        _redir: &str,
        _ver: &str,
        secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, McpEngineError> {
        *self.seen_secret.lock().unwrap() = secret.map(|s| s.expose_secret().to_owned());
        Ok(ExchangedTokens {
            access_token: SecretString::from(ACCESS),
            refresh_token: None,
            token_expires_at: Some(now() + chrono::Duration::hours(8)),
            scopes_granted: None,
        })
    }
}

/// Empty LLM store: workflow-detail pages only read bindings/connections.
/// The other methods are unreachable from the MCP UI tests.
struct FakeLlmStore;
#[async_trait]
impl LlmProviderStore for FakeLlmStore {
    async fn create_llm_auth_request(
        &self,
        _: &NewLlmAuthRequest,
    ) -> Result<(), LlmProviderStoreError> {
        unimplemented!()
    }
    async fn consume_llm_auth_request(
        &self,
        _: &AuthContext,
        _: &Sha256Hex,
        _: DateTime<Utc>,
    ) -> Result<Option<ConsumedLlmAuthRequest>, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn purge_expired_llm_auth_requests(
        &self,
        _: DateTime<Utc>,
        _: u32,
    ) -> Result<u64, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn insert_connection(
        &self,
        _: &AuthContext,
        _: &NewLlmProviderConnection,
        _: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn update_connection_secret(
        &self,
        _: &AuthContext,
        _: Uuid,
        _: &ReloginSecret,
        _: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn get_connection(
        &self,
        _: &AuthContext,
        _: Uuid,
    ) -> Result<Option<LlmProviderConnection>, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn list_connections(
        &self,
        _: &AuthContext,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError> {
        Ok(Vec::new())
    }
    async fn patch_connection(
        &self,
        _: &AuthContext,
        _: Uuid,
        _: &LlmProviderPatch,
        _: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn delete_connection(
        &self,
        _: &AuthContext,
        _: Uuid,
        _: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn list_workflow_bindings(
        &self,
        _: &AuthContext,
        _: Uuid,
    ) -> Result<Vec<LlmProviderBinding>, LlmProviderStoreError> {
        Ok(Vec::new())
    }
    async fn bind_workflow_llm_provider(
        &self,
        _: &AuthContext,
        _: Uuid,
        _: Uuid,
        _: DateTime<Utc>,
    ) -> Result<LlmProviderBinding, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn unbind_workflow_llm_provider(
        &self,
        _: &AuthContext,
        _: Uuid,
        _: Uuid,
        _: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn replace_workflow_bindings(
        &self,
        _: &AuthContext,
        _: Uuid,
        _: &[Uuid],
        _: DateTime<Utc>,
    ) -> Result<Vec<LlmProviderBinding>, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn load_execution_connections(
        &self,
        _: Uuid,
        _: Option<Uuid>,
        _: Uuid,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn reserve_spend(
        &self,
        _: factory_core::ids::AttemptId,
        _: Uuid,
        _: i64,
        _: DateTime<Utc>,
    ) -> Result<i64, LlmProviderStoreError> {
        unimplemented!()
    }
    async fn settle_spend_reservations(
        &self,
        _: factory_core::ids::AttemptId,
        _: DateTime<Utc>,
    ) -> Result<(), LlmProviderStoreError> {
        unimplemented!()
    }
}

struct FakeWorkflowStore {
    detail: WorkflowDetail,
}
#[async_trait]
impl WorkflowStore for FakeWorkflowStore {
    async fn create_workflow_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: &CreateWorkflowRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowDetail>, RunStoreError> {
        unimplemented!()
    }
    async fn create_workflow_revision_idempotent(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: &IdempotencyKey,
        _: &CreateWorkflowRevisionRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, RunStoreError> {
        unimplemented!()
    }
    async fn update_workflow_metadata(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: &UpdateWorkflowMetadataRequest,
        _: DateTime<Utc>,
    ) -> Result<Workflow, RunStoreError> {
        unimplemented!()
    }
    async fn archive_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        unimplemented!()
    }
    async fn get_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
    ) -> Result<WorkflowDetail, RunStoreError> {
        Ok(self.detail.clone())
    }
    async fn list_workflows(
        &self,
        _: &AuthContext,
        _: Option<&str>,
        _: u32,
        _: Option<factory_core::ports::WorkflowListCursor>,
    ) -> Result<Vec<Workflow>, RunStoreError> {
        Ok(vec![self.detail.workflow.clone()])
    }
    async fn list_workflow_revisions(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
        _: Option<u32>,
    ) -> Result<Vec<WorkflowRevisionSummary>, RunStoreError> {
        Ok(Vec::new())
    }
    async fn get_workflow_revision(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<WorkflowRevision, RunStoreError> {
        Ok(self.detail.revision.clone())
    }
    async fn list_runs_for_workflow(
        &self,
        _: &AuthContext,
        _: WorkflowId,
        _: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        Ok(Vec::new())
    }
}

struct Setup {
    auth_state: AuthState,
    sealer: SecretEncryption,
    mcp_oauth: McpOAuth,
    fake: Arc<FakeMcp>,
    engine: Arc<FakeEngine>,
    ctx: AuthContext,
    server_id: McpServerId,
    private_key: String,
}

async fn setup() -> Setup {
    let identity = Arc::new(InMemoryIdentityStore::new());
    let outcome = identity
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "111".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[],
            now(),
        )
        .await
        .unwrap();
    identity
        .create_session(&NewSession {
            token_sha256: hash_session_token(BROWSER),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now() + chrono::Duration::days(30),
            created_at: now(),
        })
        .await
        .unwrap();
    let ctx = AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: "github-user-111".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    };
    let fake = Arc::new(FakeMcp::default());
    fake.admins.lock().unwrap().insert(ctx.user_id);
    // XSS name cannot go through McpServerName validation, so insert via a
    // record whose name is set from a raw-valid name then mutated in the map
    // is not possible; use error field + endpoint for XSS assertions instead.
    let mut rec = record(&ctx, "github-mcp", false);
    rec.auth_status = McpAuthStatus::Connected;
    let server_id = rec.id;
    fake.insert(rec);
    let (pubkey, private_key) = generate_keypair();
    let sealer = SecretEncryption::from_base64("v1", &pubkey).unwrap();
    let registry = Arc::new(OperatorOAuthClientRegistry::parse(&serde_json::json!([{
        "profile": "github", "issuer": "https://github.com/login/oauth",
        "authorization_endpoint": "https://auth.example/authorize", "token_endpoint": "https://auth.example/token",
        "client_id": "cid", "client_secret": PROFILE_SECRET, "token_endpoint_auth_method": "client_secret_post", "send_scopes": false
    }]).to_string()).unwrap());
    let engine = Arc::new(FakeEngine {
        seen_secret: Mutex::new(None),
        seen_scope_meta: Mutex::new(None),
    });
    let auth_state = AuthState {
        identity_store: identity,
        identity_provider: Arc::new(FakeProvider),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        clock: Arc::new(FixedClock),
        local_login_enabled: false,
        github_login_enabled: true,
        trusted_proxy_cidrs: Arc::new(Vec::new()),
        public_base_url: None,
    };
    Setup {
        auth_state,
        sealer,
        mcp_oauth: McpOAuth::with_engine(fake.clone(), engine.clone(), registry),
        fake,
        engine,
        ctx,
        server_id,
        private_key: private_key.expose_secret().to_owned(),
    }
}

fn csrf() -> String {
    csrf_token_for(hash_session_token(BROWSER).as_str())
}

async fn req(
    router: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<String>,
    body: Option<String>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Body::from(v)
        }
        None => Body::empty(),
    };
    let resp = router.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// The authorize URL carried by the navigation page a connect form gets,
/// with the HTML escaping undone.
fn handoff_url(body: &str) -> String {
    let start = body.find("<a href=\"").expect("handoff link") + 9;
    let rest = &body[start..];
    rest[..rest.find('"').expect("handoff link end")].replace("&#38;", "&")
}

fn state_param(body: &str) -> String {
    let location = handoff_url(body);
    Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == "state")
        .expect("state parameter")
        .1
        .into_owned()
}
fn auth_router(s: &Setup) -> axum::Router {
    axum::Router::new()
        .ui_route("/auth/mcp/{id}/connect", post(mcp_auth::connect))
        .ui_route("/auth/mcp/callback", get(mcp_auth::callback))
        .with_state(BrowserFlowState {
            auth: s.auth_state.clone(),
            api: web_state(s).api,
        })
}

/// Signs in a second user as an admin of a tenant of their own.
async fn other_admin_session(s: &Setup) -> String {
    let token = "other-admin-browser-token-123456";
    let outcome = s
        .auth_state
        .identity_store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "222".to_owned(),
                login: "bob".to_owned(),
                email: None,
            },
            &[],
            now(),
        )
        .await
        .unwrap();
    s.auth_state
        .identity_store
        .create_session(&NewSession {
            token_sha256: hash_session_token(token),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now() + chrono::Duration::days(30),
            created_at: now(),
        })
        .await
        .unwrap();
    s.fake.admins.lock().unwrap().insert(outcome.user_id);
    format!("factory_session={token}")
}

#[tokio::test]
async fn pkce_flow_csrf_state_admin_and_sealed_bundle() {
    let s = setup().await;
    let router = auth_router(&s);
    let session = format!("factory_session={BROWSER}");
    let uri = format!("/auth/mcp/{}/connect", s.server_id);
    // CSRF failure.
    let (st, _, _) = req(
        &router,
        "POST",
        &uri,
        Some(session.clone()),
        Some("csrf_token=wrong".to_owned()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Unauthenticated.
    let (st, _, _) = req(
        &router,
        "POST",
        &uri,
        None,
        Some(format!("csrf_token={}", csrf())),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Happy connect: a navigation page to authorize, no scope param
    // (send_scopes=false), PKCE S256. A 303 would be a cross-origin
    // redirect after a form submission, which the strict form-action
    // policy may block (issue #258).
    let (st, headers, body) = req(
        &router,
        "POST",
        &uri,
        Some(session.clone()),
        Some(format!("csrf_token={}", csrf())),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers.get(header::LOCATION).is_none());
    let loc = handoff_url(&body);
    assert!(loc.starts_with("https://auth.example/authorize?"), "{loc}");
    assert!(loc.contains("code_challenge_method=S256"), "{loc}");
    assert!(!loc.contains("scope="), "scope must be omitted: {loc}");
    assert!(!loc.contains(PROFILE_SECRET), "{loc}");
    let state = state_param(&body);
    // A state this session never started.
    let (st, _, _) = req(
        &router,
        "GET",
        "/auth/mcp/callback?code=abc&state=wrong",
        Some(session.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // A forwarded link: no session, then another user's session. Neither
    // attaches anything nor burns the initiator's state.
    let other = other_admin_session(&s).await;
    let cb = format!("/auth/mcp/callback?code=abc&state={state}");
    for (cookie, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(other), StatusCode::BAD_REQUEST),
    ] {
        let (st, _, body) = req(&router, "GET", &cb, cookie, None).await;
        assert_eq!(st, expected, "{body}");
        assert!(s.fake.stored.lock().unwrap().is_none());
    }
    // Callback succeeds.
    let (st, headers, body) = req(&router, "GET", &cb, Some(session.clone()), None).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(
        headers.get(header::LOCATION).unwrap().to_str().unwrap(),
        "/ui/mcp-servers"
    );
    assert!(!body.contains(ACCESS) && !body.contains(PROFILE_SECRET));
    // Profile secret came from memory only.
    assert_eq!(
        s.engine.seen_secret.lock().unwrap().as_deref(),
        Some(PROFILE_SECRET)
    );
    // Replay fails (atomic consume).
    let (st, _, _) = req(&router, "GET", &cb, Some(session.clone()), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Sealed bundle opens under canonical_mcp_aad; secret never in stored metadata.
    let stored = s.fake.stored.lock().unwrap().clone().unwrap();
    assert!(!format!("{:?}", stored.oauth_metadata).contains(PROFILE_SECRET));
    assert!(!format!("{:?}", stored.oauth_metadata).contains(ACCESS));
    assert!(!stored.has_refresh_token);
    let mut ring = SecretDecryptionRing::new();
    ring.insert_base64("v1", &s.private_key).unwrap();
    let aad = canonical_mcp_aad(s.ctx.tenant_id, s.server_id.as_uuid(), "oauth2", "v1");
    let opened = ring.open("v1", &stored.secret_encrypted, &aad).unwrap();
    let bundle = McpOAuthSecretBundle::from_json_bytes(opened.expose_secret()).unwrap();
    assert_eq!(bundle.access_token.expose_secret(), ACCESS);
    assert!(bundle.refresh_token.is_none());
    // Wrong AAD fails.
    let bad_aad = canonical_mcp_aad(s.ctx.tenant_id, Uuid::new_v4(), "oauth2", "v1");
    assert!(ring.open("v1", &stored.secret_encrypted, &bad_aad).is_err());
}

#[tokio::test]
async fn callback_after_reconfiguration_or_demotion_persists_nothing() {
    let s = setup().await;
    let router = auth_router(&s);
    let session = format!("factory_session={BROWSER}");
    let uri = format!("/auth/mcp/{}/connect", s.server_id);
    for (demoted, expected) in [
        (false, StatusCode::CONFLICT),
        (true, StatusCode::BAD_REQUEST),
    ] {
        let (st, _, body) = req(
            &router,
            "POST",
            &uri,
            Some(session.clone()),
            Some(format!("csrf_token={}", csrf())),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let state = state_param(&body);
        if demoted {
            s.fake.admins.lock().unwrap().remove(&s.ctx.user_id);
        } else {
            let mut servers = s.fake.servers.lock().unwrap();
            servers
                .get_mut(&s.server_id.as_uuid())
                .unwrap()
                .oauth_config_generation += 1;
        }
        let (st, _, _) = req(
            &router,
            "GET",
            &format!("/auth/mcp/callback?code=abc&state={state}"),
            Some(session.clone()),
            None,
        )
        .await;
        assert_eq!(st, expected);
        assert!(s.fake.stored.lock().unwrap().is_none());
    }
    // A callback whose iss differs from the recorded issuer is refused (#309).
    let (st, _, body) = req(
        &router,
        "POST",
        &uri,
        Some(session.clone()),
        Some(format!("csrf_token={}", csrf())),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let state = state_param(&body);
    let (st, _, _) = req(
        &router,
        "GET",
        &format!("/auth/mcp/callback?code=abc&state={state}&iss=https://attacker.example"),
        Some(session.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(s.fake.stored.lock().unwrap().is_none());
}

fn web_state(s: &Setup) -> WebState {
    let pool = PgPool::connect_lazy("postgres://factory:factory@127.0.0.1:1/factory").unwrap();
    let pg = Arc::new(PgStore::new(pool));
    let wf_id = WorkflowId::from_uuid(Uuid::new_v4());
    let yaml = "version: \"1\"\nname: wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let detail = WorkflowDetail {
        workflow: Workflow {
            id: wf_id,
            name: "wf".to_owned(),
            description: String::new(),
            latest_revision: 1,
            archived_at: None,
            created_by: "alice".to_owned(),
            created_at: now(),
            updated_at: now(),
        },
        revision: WorkflowRevision {
            workflow_id: wf_id,
            revision: 1,
            workflow_yaml: yaml.to_owned(),
            workflow_sha256: Sha256Hex::digest_bytes(yaml.as_bytes()),
            layout: None,
            created_by: "alice".to_owned(),
            created_at: now(),
        },
    };
    // Bind with unset ceiling for the ceiling-copy assertion.
    s.fake.bindings.lock().unwrap().push(WorkflowMcpBinding {
        workflow_id: wf_id.as_uuid(),
        mcp_server_id: s.server_id,
        name: "github-mcp".to_owned(),
        allowed_tools: None,
    });
    let api = ApiState::new(ApiStateDeps {
        run_control: pg.clone(),
        run_store: pg.clone(),
        artifact_store: pg.clone(),
        identity_store: s.auth_state.identity_store.clone(),
        identity_provider: Arc::new(
            GithubProvider::new("id".to_owned(), SecretString::from("secret")).unwrap(),
        ),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: Arc::new(FakeWorkflowStore { detail }),
        repository_store: pg.clone(),
        work_item_store: pg.clone(),
        intake_rule_store: pg.clone(),
        schedule_store: pg.clone(),
        webhook_store: pg.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: pg.clone(),
        trace_store: pg.clone(),
        trace_destination_store: pg.clone(),
        llm_provider_store: Arc::new(FakeLlmStore),
        mcp_store: s.fake.clone(),
        mcp_oauth: Some(s.mcp_oauth.clone()),
        llm_enrollments: Arc::new(LlmEnrollmentRegistry::new()),
        secret_sealer: Some(s.sealer.clone()),
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::new(AtomicBool::new(false)),
    });
    WebState { api }
}

#[tokio::test]
async fn ui_pages_status_ceiling_and_xss_escaping() {
    let s = setup().await;
    // has_refresh_token=false copy is a unit-level claim too.
    let rec = s
        .fake
        .get_mcp_server(&s.ctx, s.server_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        auth_status_copy(&rec),
        "Connected (relogin required upon expiry)"
    );
    let ws = web_state(&s);
    let wf_id = ws
        .api
        .workflows()
        .list(&s.ctx, None, 10, None)
        .await
        .unwrap()[0]
        .id;
    let router = axum::Router::new()
        .ui_route("/ui/mcp-servers", get(ui::list_mcp_servers))
        .ui_route("/ui/workflows/{id}", get(ui::workflow_detail))
        .layer(Extension(s.ctx.clone()))
        .layer(Extension(CsrfToken(csrf())))
        .with_state(ws);
    let (st, _, body) = req(&router, "GET", "/ui/mcp-servers", None, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.contains("Connected (relogin required upon expiry)"),
        "{body}"
    );
    assert!(
        body.contains("github-mcp") && body.contains("https://example.com/mcp"),
        "{body}"
    );
    assert!(
        body.contains(&s.ctx.user_id.to_string()),
        "connected_by transparency: {body}"
    );
    assert!(
        body.contains("Connect OAuth") || body.contains("Relogin"),
        "{body}"
    );
    // XSS: last_auth_error script must be escaped, never live markup.
    assert!(!body.contains("<script>alert(1)</script>"), "{body}");
    assert!(
        body.contains("&lt;script&gt;")
            || body.contains("&#60;script&#62;")
            || body.contains("&#x3c;script"),
        "{body}"
    );
    assert!(
        !body.contains(ACCESS) && !body.contains(PROFILE_SECRET),
        "{body}"
    );
    // Workflow detail: unset ceiling verbatim copy.
    let (st, _, body) = req(
        &router,
        "GET",
        &format!("/ui/workflows/{}", wf_id.as_uuid()),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.contains("All tools (includes any current and future tools exposed by this server)"),
        "{body}"
    );
    assert!(body.contains("github-mcp"), "{body}");
}

#[tokio::test]
async fn workflow_pages_fail_when_mcp_data_cannot_be_loaded() {
    let s = setup().await;
    let ws = web_state(&s);
    let wf_id = s.fake.bindings.lock().unwrap()[0].workflow_id;
    let router = axum::Router::new()
        .ui_route("/ui/workflows/new", get(ui::workflow_new))
        .ui_route("/ui/workflows/{id}", get(ui::workflow_detail))
        .ui_route("/ui/workflows/{id}/edit", get(ui::workflow_edit))
        .layer(Extension(s.ctx.clone()))
        .layer(Extension(CsrfToken(csrf())))
        .with_state(ws);
    let detail = format!("/ui/workflows/{wf_id}");
    let edit = format!("{detail}/edit");
    for (failing, uri) in [
        ("servers", "/ui/workflows/new"),
        ("servers", &detail),
        ("bindings", &detail),
        ("servers", &edit),
        ("bindings", &edit),
    ] {
        *s.fake.failing_list.lock().unwrap() = None;
        let (st, _, body) = req(&router, "GET", uri, None, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}: {body}");
        *s.fake.failing_list.lock().unwrap() = Some(failing);
        let (st, _, body) = req(&router, "GET", uri, None, None).await;
        assert_eq!(
            st,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{failing} {uri}: {body}"
        );
    }
}

#[tokio::test]
async fn rebound_mcp_server_prefills_its_tool_ceiling() {
    // #391: re-binding must not silently drop an existing tool ceiling.
    let s = setup().await;
    let ws = web_state(&s);
    let wf_id = s.fake.bindings.lock().unwrap()[0].workflow_id;
    // Drop the seed binding; the POST below is the only bind.
    s.fake.bindings.lock().unwrap().clear();
    let router = axum::Router::new()
        .ui_route("/ui/workflows/{id}", get(ui::workflow_detail))
        .ui_route(
            "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/bind",
            post(ui::bind_workflow_mcp),
        )
        .layer(Extension(s.ctx.clone()))
        .layer(Extension(CsrfToken(csrf())))
        .with_state(ws);
    let bind = format!(
        "/ui/workflows/{wf_id}/mcp-servers/{}/bind",
        s.server_id.as_uuid()
    );
    let (st, _, body) = req(
        &router,
        "POST",
        &bind,
        None,
        Some(format!(
            "csrf_token={}&allowed_tools=read_issues,read_prs",
            csrf()
        )),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let (st, _, body) = req(
        &router,
        "GET",
        &format!("/ui/workflows/{wf_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.contains("value=\"read_issues, read_prs\""),
        "bind form must prefill the current ceiling: {body}"
    );
    assert!(
        body.contains(">Update<"),
        "bound row must say Update: {body}"
    );
}

#[tokio::test]
async fn injected_clients_and_private_allowlist_reach_the_oauth_engine() {
    // A real private address of this host: loopback is always refused, and
    // only an allowlisted private target may receive a connection.
    // Hosts without a private IPv4 route (e.g. some CI containers) cannot
    // run this check: skip with a clear message instead of panicking.
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if probe.connect("10.255.255.255:9").is_err() {
        eprintln!("skipping: no private IPv4 route on this host");
        return;
    }
    let ip = probe.local_addr().unwrap().ip();
    if !factory_core::egress::is_private_ip(ip) {
        eprintln!("skipping: routed address {ip} is not a private IPv4 on this host");
        return;
    }
    let clients = SecretString::from(serde_json::json!([{
        "profile": "github", "issuer": "https://issuer.example", "client_id": "cid",
        "authorization_endpoint": "https://auth.example/authorize", "token_endpoint": "https://auth.example/token"
    }]).to_string());
    for allowlisted in [false, true] {
        let s = setup().await;
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let endpoint = format!("https://{target}/mcp");
        let allowlist = allowlisted.then_some(target);
        s.fake
            .servers
            .lock()
            .unwrap()
            .get_mut(&s.server_id.as_uuid())
            .unwrap()
            .endpoint_url = McpEndpointUrl::parse(&endpoint).unwrap();
        let accept = tokio::spawn(async move { drop(listener.accept().await.unwrap()) });
        let mut api = web_state(&s).api;
        let config = McpOperatorConfig::parse(allowlist.as_deref(), Some(&clients)).unwrap();
        api.set_mcp_oauth(Some(McpOAuth::new(s.fake.clone(), config).unwrap()));
        let router = factory_web::mount_web_and_metrics(axum::Router::new(), api);
        let uri = format!("/auth/mcp/{}/connect", s.server_id);
        let (st, _, body) = req(
            &router,
            "POST",
            &uri,
            Some(format!("factory_session={BROWSER}")),
            Some(format!("csrf_token={}", csrf())),
        )
        .await;
        // The listener speaks no TLS, so discovery fails either way.
        assert_eq!(st, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(accept.is_finished(), allowlisted, "allowlist {allowlist:?}");
    }
}
