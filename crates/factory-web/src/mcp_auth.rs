//! `POST /auth/mcp/{id}/connect` + `GET /auth/mcp/callback`: browser PKCE
//! connect flow for remote MCP servers, mirroring `llm_auth.rs` (session +
//! CSRF + `SameSite=Lax` state cookie + constant-time state + atomic consume
//! with still-admin re-verification in the store + live-session match).
//! Profile `client_secret` comes only from the in-memory operator registry.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Json, Redirect, Response};
use factory_api::auth::hash_session_token;
use factory_api::mcp_oauth_client::{
    ExchangedTokens, McpOAuthHttpClient, exchange_authorization_code, register_dynamic_client,
    resolve_mcp_oauth_plan,
};
use factory_core::egress::EgressNetworkPolicy;
use factory_core::identity::AuthContext;
use factory_core::llm_crypto::canonical_mcp_aad;
use factory_core::mcp::{
    McpAuthMode, McpOAuthMetadata, McpOAuthSecretBundle, McpServerId, McpServerRecord,
    NewMcpOAuthRequest, StoreMcpOAuthTokens,
};
use factory_core::mcp_oauth::{
    OperatorOAuthClient, OperatorOAuthClientRegistry, TokenEndpointAuthMethod,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::auth::{
    AUTH_REQUEST_TTL_SECS, AuthState, OAuthPkce, append_cookie, authenticate_request,
    clear_state_cookie_value, csrf_token_for, safe_next, state_cookie_value, tokens_match,
    verify_state_cookie,
};
use crate::origin::{MaybeConnectInfo, OriginPolicy, connect_peer};

/// Discovery/DCR/exchange port so tests can substitute a deterministic engine.
#[async_trait]
pub trait McpOAuthEngine: Send + Sync + 'static {
    /// Resolves endpoints/scopes/client for `server` (DCR when needed).
    async fn resolve_plan(
        &self,
        server: &McpServerRecord,
        callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, String>;
    /// Exchanges `code` at the token endpoint described by `metadata`.
    /// `profile_secret` is supplied from process memory only.
    async fn exchange(
        &self,
        metadata: &McpOAuthMetadata,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        profile_secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, String>;
}

/// Non-secret result of discovery/DCR.
#[derive(Debug, Clone)]
pub struct ResolvedMcpOAuth {
    pub metadata: McpOAuthMetadata,
    pub authorization_endpoint: String,
}

/// Production engine backed by `factory-api`'s SSRF-hardened OAuth client.
pub struct ApiMcpOAuthEngine {
    client: McpOAuthHttpClient,
    registry: Arc<OperatorOAuthClientRegistry>,
}

impl ApiMcpOAuthEngine {
    #[must_use]
    pub fn new(registry: Arc<OperatorOAuthClientRegistry>) -> Option<Self> {
        McpOAuthHttpClient::new(EgressNetworkPolicy::default())
            .ok()
            .map(|client| Self { client, registry })
    }
    #[must_use]
    pub fn with_client(client: McpOAuthHttpClient, registry: Arc<OperatorOAuthClientRegistry>) -> Self {
        Self { client, registry }
    }
}

#[async_trait]
impl McpOAuthEngine for ApiMcpOAuthEngine {
    async fn resolve_plan(
        &self,
        server: &McpServerRecord,
        callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, String> {
        let profile = server
            .oauth_client_profile
            .as_deref()
            .and_then(|p| self.registry.by_profile(p));
        if server.oauth_client_profile.is_some() && profile.is_none() {
            return Err("configured operator OAuth profile is not available".to_owned());
        }
        let plan = resolve_mcp_oauth_plan(
            &self.client,
            &self.registry,
            &server.endpoint_url,
            profile,
            server.oauth_scopes.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;
        // Public-only DCR when discovery gave no client identity.
        let (client_id, auth_method) = match plan.client_id.clone() {
            Some(id) => {
                let method = profile.map_or("none", |p| p.token_endpoint_auth_method.as_str());
                (Some(id), Some(method.to_owned()))
            }
            None => {
                let reg_url = plan
                    .registration_endpoint
                    .as_deref()
                    .ok_or_else(|| "no client_id and no registration endpoint".to_owned())?;
                let reg_url = Url::parse(reg_url).map_err(|_| "invalid registration endpoint".to_owned())?;
                let registered = register_dynamic_client(
                    &self.client,
                    &reg_url,
                    callback_url,
                    plan.scopes.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;
                (
                    Some(registered.client_id),
                    Some(registered.token_endpoint_auth_method),
                )
            }
        };
        Ok(ResolvedMcpOAuth {
            authorization_endpoint: plan.authorization_endpoint.clone(),
            metadata: McpOAuthMetadata {
                issuer: Some(plan.issuer),
                resource: Some(plan.resource),
                authorization_endpoint: Some(plan.authorization_endpoint),
                token_endpoint: Some(plan.token_endpoint),
                registration_endpoint: plan.registration_endpoint,
                client_id,
                client_profile: plan.operator_profile,
                token_endpoint_auth_method: auth_method,
                scopes_requested: plan.scopes,
                scopes_granted: None,
            },
        })
    }

    async fn exchange(
        &self,
        metadata: &McpOAuthMetadata,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        profile_secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, String> {
        let token_endpoint = metadata
            .token_endpoint
            .as_deref()
            .ok_or_else(|| "missing token endpoint".to_owned())?;
        let token_url = Url::parse(token_endpoint).map_err(|_| "invalid token endpoint".to_owned())?;
        let client_id = metadata
            .client_id
            .as_deref()
            .ok_or_else(|| "missing client_id".to_owned())?;
        let auth_method = match metadata.token_endpoint_auth_method.as_deref() {
            Some("client_secret_post") => TokenEndpointAuthMethod::ClientSecretPost,
            Some("client_secret_basic") => TokenEndpointAuthMethod::ClientSecretBasic,
            _ => TokenEndpointAuthMethod::None,
        };
        exchange_authorization_code(
            &self.client,
            &token_url,
            code,
            redirect_uri,
            code_verifier,
            client_id,
            profile_secret,
            auth_method,
            metadata.resource.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Deserialize)]
pub struct McpConnectForm {
    csrf_token: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct McpCallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

fn text(status: StatusCode, body: &str) -> Response {
    (status, body.to_owned()).into_response()
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"))
}

fn callback_url(policy: &OriginPolicy, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<Url> {
    let scheme = policy.request_scheme(headers, peer);
    let authority = policy.effective_authority(headers, peer);
    let host = authority.as_deref().unwrap_or("127.0.0.1");
    let url = Url::parse(&format!("{scheme}://{host}/auth/mcp/callback")).ok()?;
    if url.path() != "/auth/mcp/callback"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(url)
}

fn authorize_url(resolved: &ResolvedMcpOAuth, callback: &Url, pkce: &OAuthPkce) -> Option<Url> {
    let mut url = Url::parse(&resolved.authorization_endpoint).ok()?;
    let client_id = resolved.metadata.client_id.as_deref()?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", client_id);
        q.append_pair("redirect_uri", callback.as_str());
        q.append_pair("state", &pkce.state);
        q.append_pair("code_challenge", &pkce.challenge);
        q.append_pair("code_challenge_method", "S256");
        if let Some(resource) = resolved.metadata.resource.as_deref().filter(|s| !s.is_empty()) {
            q.append_pair("resource", resource);
        }
        // `scopes_requested` already omitted upstream when send_scopes=false.
        if let Some(scope) = resolved.metadata.scopes_requested.as_deref().filter(|s| !s.is_empty()) {
            q.append_pair("scope", scope);
        }
    }
    Some(url)
}

async fn require_admin_session(
    auth: &AuthState,
    headers: &HeaderMap,
    form: &McpConnectForm,
) -> Result<AuthContext, Response> {
    let Some((context, seed)) = authenticate_request(headers, auth).await else {
        return Err(text(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return Err(text(StatusCode::FORBIDDEN, "CSRF validation failed."));
    }
    context
        .require_admin("connecting MCP servers")
        .map_err(|_| text(StatusCode::FORBIDDEN, "Tenant admin role required."))?;
    Ok(context)
}

/// `POST /auth/mcp/{id}/connect` — starts OAuth for an existing MCP server.
pub async fn connect(
    State(auth): State<AuthState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<McpConnectForm>,
) -> Response {
    if auth.secret_sealer.is_none() || auth.mcp_oauth_engine.is_none() || auth.mcp_oauth_flow_store.is_none() {
        return text(StatusCode::SERVICE_UNAVAILABLE, "MCP OAuth login is not configured.");
    }
    let context = match require_admin_session(&auth, &headers, &form).await {
        Ok(c) => c,
        Err(res) => return res,
    };
    let Some(admin) = &auth.mcp_admin_store else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "MCP storage unavailable.");
    };
    let server = match admin.get_mcp_server(&context, McpServerId(id)).await {
        Ok(Some(s)) => s,
        Ok(None) => return text(StatusCode::NOT_FOUND, "MCP server not found."),
        Err(err) => {
            tracing::error!(error = %err, "mcp server lookup failed");
            return text(StatusCode::INTERNAL_SERVER_ERROR, "Lookup failed.");
        }
    };
    if server.auth_mode != McpAuthMode::OAuth2 {
        return text(StatusCode::BAD_REQUEST, "This MCP server does not use OAuth.");
    }
    let policy = auth.origin_policy();
    let peer_ip = connect_peer(peer);
    let Some(callback) = callback_url(&policy, &headers, peer_ip) else {
        return text(StatusCode::BAD_REQUEST, "Cannot determine callback URL.");
    };
    let Some(engine) = &auth.mcp_oauth_engine else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "MCP OAuth login is not configured.");
    };
    let resolved = match engine.resolve_plan(&server, callback.as_str()).await {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(error = %err, "mcp oauth discovery failed");
            return text(StatusCode::BAD_GATEWAY, "MCP OAuth discovery failed.");
        }
    };
    let pkce = OAuthPkce::generate();
    let Some(authorize) = authorize_url(&resolved, &callback, &pkce) else {
        return text(StatusCode::BAD_GATEWAY, "Invalid authorization endpoint.");
    };
    let now = auth.clock.now();
    let Some(expires_at) = now.checked_add_signed(chrono::Duration::seconds(AUTH_REQUEST_TTL_SECS)) else {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "Session expiry out of range.");
    };
    let request = NewMcpOAuthRequest {
        state_sha256: pkce.state_sha256.as_str().to_owned(),
        tenant_id: context.tenant_id,
        mcp_server_id: server.id,
        user_id: context.user_id,
        code_verifier: pkce.verifier.expose_secret().to_owned(),
        oauth_metadata: resolved.metadata,
        expires_at,
    };
    let Some(flow) = &auth.mcp_oauth_flow_store else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "MCP OAuth login is not configured.");
    };
    if let Err(err) = flow.create_mcp_oauth_request(&request).await {
        tracing::error!(error = %err, "failed to persist mcp oauth request");
        return text(StatusCode::SERVICE_UNAVAILABLE, "Unable to start MCP login; try again.");
    }
    // `next` is retained only via safe_next at callback time through session flow;
    // the auth request row has no next column, so default post-login target is the list.
    let _ = safe_next(form.next.as_deref());
    let secure = policy.request_is_https(&headers, peer_ip);
    let mut res = if wants_json(&headers) {
        Json(serde_json::json!({ "authorize_url": authorize.as_str() })).into_response()
    } else {
        let mut res = StatusCode::SEE_OTHER.into_response();
        if let Ok(location) = HeaderValue::try_from(authorize.as_str()) {
            res.headers_mut().insert(header::LOCATION, location);
        }
        res
    };
    append_cookie(&mut res, &state_cookie_value(&pkce.state, secure));
    res
}

/// `GET /auth/mcp/callback?code&state`
pub async fn callback(
    State(auth): State<AuthState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<McpCallbackQuery>,
) -> Response {
    let peer_ip = connect_peer(peer);
    let secure = auth.origin_policy().request_is_https(&headers, peer_ip);
    let fail = |status: StatusCode, body: &str| {
        let mut res = text(status, body);
        append_cookie(&mut res, &clear_state_cookie_value(secure));
        res
    };
    let (Some(sealer), Some(flow), Some(engine)) = (
        &auth.secret_sealer,
        &auth.mcp_oauth_flow_store,
        &auth.mcp_oauth_engine,
    ) else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "MCP OAuth login is not configured.");
    };
    let (code, query_state) = match verify_state_cookie(&headers, query.code, query.state) {
        Ok(pair) => pair,
        Err(reason) => return fail(StatusCode::BAD_REQUEST, reason),
    };
    let now = auth.clock.now();
    let state_hash = hash_session_token(&query_state);
    let consumed = match flow.consume_mcp_oauth_request(state_hash.as_str(), now).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return fail(StatusCode::BAD_REQUEST, "Login session expired, already used, or no longer authorized.");
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to consume mcp oauth request");
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "Login failed.");
        }
    };
    let context = match authenticate_request(&headers, &auth).await {
        Some((ctx, _)) if ctx.user_id == consumed.user_id && ctx.tenant_id == consumed.tenant_id => ctx,
        _ => return fail(StatusCode::UNAUTHORIZED, "Login session expired or no longer authorized."),
    };
    // Redirect URI must match the one sent at authorize time.
    let policy = auth.origin_policy();
    let Some(callback) = callback_url(&policy, &headers, peer_ip) else {
        return fail(StatusCode::BAD_REQUEST, "Cannot determine callback URL.");
    };
    let profile: Option<&OperatorOAuthClient> = consumed
        .oauth_metadata
        .client_profile
        .as_deref()
        .and_then(|p| auth.mcp_operator_clients.by_profile(p));
    if consumed.oauth_metadata.client_profile.is_some() && profile.is_none() {
        return fail(StatusCode::BAD_GATEWAY, "Operator OAuth profile unavailable.");
    }
    let profile_secret: Option<&SecretString> = profile.and_then(|p| p.client_secret.as_ref());
    let exchanged = match engine
        .exchange(&consumed.oauth_metadata, &code, callback.as_str(), &consumed.code_verifier, profile_secret)
        .await
    {
        Ok(t) => t,
        Err(err) => {
            tracing::warn!(error = %err, "mcp oauth exchange failed");
            return fail(StatusCode::UNAUTHORIZED, "MCP OAuth login failed.");
        }
    };
    let has_refresh = exchanged.refresh_token.is_some();
    let bundle = McpOAuthSecretBundle {
        access_token: exchanged.access_token,
        refresh_token: exchanged.refresh_token,
    };
    let plaintext = match bundle.to_json_bytes() {
        Ok(b) => b,
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "Failed to save MCP connection."),
    };
    let aad = canonical_mcp_aad(consumed.tenant_id, consumed.mcp_server_id.0, "oauth2", sealer.key_id());
    let ciphertext = match sealer.seal(&plaintext, &aad) {
        Ok(c) => c,
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "Failed to save MCP connection."),
    };
    let mut metadata = consumed.oauth_metadata.clone();
    metadata.scopes_granted = exchanged.scopes_granted.clone();
    let tokens = StoreMcpOAuthTokens {
        secret_encrypted: ciphertext,
        key_id: sealer.key_id().to_owned(),
        oauth_metadata: metadata,
        token_expires_at: exchanged.token_expires_at,
        has_refresh_token: has_refresh,
        connected_by_user_id: context.user_id,
    };
    if let Err(err) = flow.store_mcp_oauth_tokens(&context, consumed.mcp_server_id, &tokens, now).await {
        tracing::error!(error = %err, "failed to store mcp oauth tokens");
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "Failed to save MCP connection.");
    }
    let mut res = Redirect::to("/ui/mcp-servers").into_response();
    append_cookie(&mut res, &clear_state_cookie_value(secure));
    res
}

/// Builds the operator registry from `FACTORY_MCP_OAUTH_CLIENTS` (empty on absence/error).
#[must_use]
pub fn registry_from_env() -> Arc<OperatorOAuthClientRegistry> {
    Arc::new(
        std::env::var("FACTORY_MCP_OAUTH_CLIENTS")
            .ok()
            .and_then(|raw| OperatorOAuthClientRegistry::parse(&raw).ok())
            .unwrap_or_else(OperatorOAuthClientRegistry::empty),
    )
}

/// Default production engine, if the HTTP client can be built.
#[must_use]
pub fn default_engine(
    registry: Arc<OperatorOAuthClientRegistry>,
) -> Option<Arc<dyn McpOAuthEngine>> {
    ApiMcpOAuthEngine::new(registry).map(|e| Arc::new(e) as Arc<dyn McpOAuthEngine>)
}
/// Profile helper for tests/callers: does this profile omit scopes?
#[must_use]
pub fn profile_send_scopes(profile: &OperatorOAuthClient) -> bool {
    profile.send_scopes
}
