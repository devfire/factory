//! OAuth authorization of a remote MCP server. The browser callback lives in
//! `factory-web`; both halves of the flow live here.
//!
//! As with [`crate::llm_connect`], only the browser session of the user and
//! tenant that started a flow can finish it. The operator profile's
//! `client_secret` comes only from the in-memory registry.

use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::McpServerId;
use factory_core::llm_crypto::{SecretEncryption, canonical_mcp_aad};
use factory_core::mcp::{
    McpAuthMode, McpOAuthMetadata, McpOAuthSecretBundle, NewMcpOAuthRequest, StoreMcpOAuthTokens,
};
use secrecy::{ExposeSecret, SecretString};
use url::Url;
use uuid::Uuid;

use crate::ApiState;
use crate::auth::hash_session_token;
use crate::dto::OAuthAuthorizationResponse;
use crate::error::ApiError;
use crate::mcp_engine::{McpEngineError, McpOAuth, ResolvedMcpOAuth};
use crate::mcp_oauth_client::McpOAuthError;
use crate::pkce::Pkce;

const CONNECT_TTL_SECS: i64 = 600;
const CALLBACK_PATH: &str = "/auth/mcp/callback";

fn configured(state: &ApiState) -> Result<(&McpOAuth, &SecretEncryption), ApiError> {
    state
        .mcp_oauth
        .as_ref()
        .zip(state.secret_sealer.as_ref())
        .ok_or_else(|| ApiError::service_unavailable("MCP OAuth login is not configured"))
}

fn callback_url(origin: &Url) -> Result<Url, ApiError> {
    origin
        .join(CALLBACK_PATH)
        .map_err(|_| ApiError::bad_request("cannot determine the callback URL"))
}

fn bad_gateway(detail: impl Into<String>) -> ApiError {
    ApiError::new(
        http::StatusCode::BAD_GATEWAY,
        "urn:factory:error:bad-gateway",
        "Bad Gateway",
        detail,
    )
}

fn save_failed() -> ApiError {
    ApiError::internal("failed to save the MCP connection")
}

/// Starts OAuth for an existing server, remembering who asked. `origin` is
/// where the authorization server sends the browser back to.
///
/// # Errors
///
/// `403` for non-admins, `404` for an unknown server, `422` for a server
/// without OAuth, `502` when discovery fails, `503` when not configured.
pub async fn start(
    state: &ApiState,
    auth: &AuthContext,
    id: Uuid,
    origin: &Url,
) -> Result<OAuthAuthorizationResponse, ApiError> {
    auth.require_admin("connecting MCP servers")?;
    let (oauth, _) = configured(state)?;
    let server = state
        .mcp_store
        .get_mcp_server(auth, McpServerId::from_uuid(id))
        .await?
        .ok_or(StoreError::McpServerNotFound(id))?;
    if server.auth_mode != McpAuthMode::OAuth2 {
        return Err(ApiError::unprocessable(
            "this MCP server does not use OAuth",
        ));
    }
    let callback = callback_url(origin)?;
    let resolved = oauth
        .engine
        .resolve_plan(&server, callback.as_str())
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "mcp oauth discovery failed");
            bad_gateway(format!("MCP OAuth discovery failed: {err}"))
        })?;
    let pkce = Pkce::generate();
    let authorize_url = authorize_url(&resolved, &callback, &pkce)
        .ok_or_else(|| bad_gateway("invalid authorization endpoint"))?;
    let expires_at = state
        .clock
        .now()
        .checked_add_signed(chrono::Duration::seconds(CONNECT_TTL_SECS))
        .ok_or_else(|| ApiError::internal("expiry out of range"))?;
    oauth
        .flow_store
        .create_mcp_oauth_request(&NewMcpOAuthRequest {
            state_sha256: pkce.state_sha256.as_str().to_owned(),
            tenant_id: auth.tenant_id,
            mcp_server_id: server.id,
            user_id: auth.user_id,
            code_verifier: pkce.verifier,
            oauth_metadata: resolved.metadata,
            oauth_config_generation: server.oauth_config_generation,
            expires_at,
        })
        .await?;
    Ok(OAuthAuthorizationResponse {
        authorize_url: authorize_url.into(),
        expires_at,
    })
}

fn authorize_url(resolved: &ResolvedMcpOAuth, callback: &Url, pkce: &Pkce) -> Option<Url> {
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
        if let Some(resource) = resolved
            .metadata
            .resource
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            q.append_pair("resource", resource);
        }
        // `scopes_requested` already omitted upstream when send_scopes=false.
        if let Some(scope) = resolved
            .metadata
            .scopes_requested
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            q.append_pair("scope", scope);
        }
    }
    Some(url)
}

/// Finishes a flow. `auth` must be the browser session of the user and tenant
/// that started it; `origin` must match the one the flow was started with.
///
/// # Errors
///
/// `400` for an unknown, expired, used or someone else's state, `401` when the
/// token exchange fails, `409` if the server was reconfigured meanwhile.
pub async fn complete(
    state: &ApiState,
    auth: &AuthContext,
    code: &str,
    oauth_state: &str,
    iss: Option<&str>,
    origin: &Url,
) -> Result<(), ApiError> {
    let (oauth, sealer) = configured(state)?;
    let callback = callback_url(origin)?;
    let now = state.clock.now();
    let consumed = oauth
        .flow_store
        .consume_mcp_oauth_request(auth, hash_session_token(oauth_state).as_str(), now)
        .await?
        .ok_or_else(|| {
            ApiError::bad_request("this connect link is unknown, expired, or not yours")
        })?;
    check_callback_iss(&consumed.oauth_metadata, iss)?;
    let profile = consumed
        .oauth_metadata
        .client_profile
        .as_deref()
        .and_then(|p| oauth.operator_clients.by_profile(p));
    if consumed.oauth_metadata.client_profile.is_some() && profile.is_none() {
        return Err(bad_gateway("operator OAuth profile unavailable"));
    }
    let profile_secret: Option<&SecretString> = profile.and_then(|p| p.client_secret.as_ref());
    let exchanged = oauth
        .engine
        .exchange(
            &consumed.oauth_metadata,
            code,
            callback.as_str(),
            consumed.code_verifier.expose_secret(),
            profile_secret,
        )
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "mcp oauth exchange failed");
            if matches!(&err, McpEngineError::OAuth(McpOAuthError::Transient(_))) {
                bad_gateway(format!("MCP OAuth login failed: {err}"))
            } else {
                ApiError::unauthorized(format!("MCP OAuth login failed: {err}"))
            }
        })?;
    let has_refresh_token = exchanged.refresh_token.is_some();
    let bundle = McpOAuthSecretBundle {
        access_token: exchanged.access_token,
        refresh_token: exchanged.refresh_token,
    };
    let plaintext = bundle.to_json_bytes().map_err(|_| save_failed())?;
    let aad = canonical_mcp_aad(
        consumed.tenant_id,
        consumed.mcp_server_id.as_uuid(),
        "oauth2",
        sealer.key_id(),
    );
    let ciphertext = sealer.seal(&plaintext, &aad).map_err(|_| save_failed())?;
    let mut metadata = consumed.oauth_metadata;
    metadata.scopes_granted = exchanged.scopes_granted;
    let tokens = StoreMcpOAuthTokens {
        secret_encrypted: ciphertext,
        key_id: sealer.key_id().to_owned(),
        oauth_metadata: metadata,
        expected_config_generation: consumed.oauth_config_generation,
        token_expires_at: exchanged.token_expires_at,
        has_refresh_token,
        connected_by_user_id: auth.user_id,
    };
    oauth
        .flow_store
        .store_mcp_oauth_tokens(auth, consumed.mcp_server_id, &tokens, now)
        .await?;
    Ok(())
}

/// RFC 9207 mix-up defense (issue #309): the callback's `iss`, when the AS
/// sends one, must equal the issuer recorded at discovery; an AS that
/// advertised support must send one. Nothing is exchanged unless this passes.
/// # Errors
/// `400` when the reported issuer differs or a supported one is missing.
fn check_callback_iss(metadata: &McpOAuthMetadata, iss: Option<&str>) -> Result<(), ApiError> {
    match iss {
        Some(reported) if Some(reported) != metadata.issuer.as_deref() => Err(
            ApiError::bad_request("the authorization server reported a different issuer"),
        ),
        None if metadata.authorization_response_iss_parameter_supported == Some(true) => Err(
            ApiError::bad_request("the authorization server did not report its issuer"),
        ),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(iss_supported: Option<bool>) -> McpOAuthMetadata {
        McpOAuthMetadata {
            issuer: Some("https://auth.example".to_owned()),
            resource: None,
            authorization_endpoint: None,
            token_endpoint: None,
            registration_endpoint: None,
            client_id: None,
            client_profile: None,
            token_endpoint_auth_method: None,
            scopes_requested: None,
            scopes_granted: None,
            authorization_response_iss_parameter_supported: iss_supported,
            redirect_uri: None,
            dynamically_registered: false,
        }
    }

    #[test]
    fn callback_iss_must_match_recorded_issuer() {
        assert!(check_callback_iss(&metadata(None), Some("https://auth.example")).is_ok());
        assert!(check_callback_iss(&metadata(None), Some("https://attacker.example")).is_err());
        assert!(check_callback_iss(&metadata(Some(true)), None).is_err());
        assert!(check_callback_iss(&metadata(Some(true)), Some("https://auth.example")).is_ok());
        assert!(check_callback_iss(&metadata(Some(false)), None).is_ok());
        assert!(check_callback_iss(&metadata(None), None).is_ok());
    }
}
