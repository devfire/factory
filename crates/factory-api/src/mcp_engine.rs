//! MCP OAuth discovery/DCR/exchange engine and its injected wiring.
use std::sync::Arc;

use crate::mcp_oauth_client::{
    ExchangedTokens, McpOAuthError, McpOAuthHttpClient, exchange_authorization_code,
    register_dynamic_client, resolve_mcp_oauth_plan,
};
use async_trait::async_trait;
use factory_core::mcp::{McpOAuthFlowStore, McpOAuthMetadata, McpServerRecord};
use factory_core::mcp_oauth::{
    McpOperatorConfig, OperatorOAuthClientRegistry, TokenEndpointAuthMethod,
};
use secrecy::SecretString;
use url::Url;

/// Everything MCP OAuth authorization needs. The engine and the callback's
/// client-secret lookup are built from the same [`McpOperatorConfig`].
#[derive(Clone)]
pub struct McpOAuth {
    pub(crate) flow_store: Arc<dyn McpOAuthFlowStore>,
    pub(crate) engine: Arc<dyn McpOAuthEngine>,
    pub(crate) operator_clients: Arc<OperatorOAuthClientRegistry>,
}

impl McpOAuth {
    /// # Errors
    /// [`McpOAuthError::Config`] if the egress-pinned HTTP client cannot be built.
    pub fn new(
        flow_store: Arc<dyn McpOAuthFlowStore>,
        config: McpOperatorConfig,
    ) -> Result<Self, McpOAuthError> {
        let McpOperatorConfig {
            egress_policy,
            oauth_clients,
        } = config;
        let client = McpOAuthHttpClient::new(egress_policy)?;
        Ok(Self {
            flow_store,
            engine: Arc::new(ApiMcpOAuthEngine::with_client(
                client,
                Arc::clone(&oauth_clients),
            )),
            operator_clients: oauth_clients,
        })
    }

    /// Wiring around a caller-supplied engine, so tests can substitute a
    /// deterministic one.
    #[must_use]
    pub fn with_engine(
        flow_store: Arc<dyn McpOAuthFlowStore>,
        engine: Arc<dyn McpOAuthEngine>,
        operator_clients: Arc<OperatorOAuthClientRegistry>,
    ) -> Self {
        Self {
            flow_store,
            engine,
            operator_clients,
        }
    }
}

/// Why a [`McpOAuthEngine`] could not plan or exchange.
#[derive(Debug, thiserror::Error)]
pub enum McpEngineError {
    #[error("configured operator OAuth profile is not available")]
    ProfileUnavailable,
    #[error("no client_id and no registration endpoint")]
    NoClientIdentity,
    #[error("invalid registration endpoint")]
    InvalidRegistrationEndpoint,
    #[error("missing token endpoint")]
    MissingTokenEndpoint,
    #[error("invalid token endpoint")]
    InvalidTokenEndpoint,
    #[error("missing client_id")]
    MissingClientId,
    #[error(transparent)]
    OAuth(#[from] McpOAuthError),
}

/// Discovery/DCR/exchange port so tests can substitute a deterministic engine.
#[async_trait]
pub trait McpOAuthEngine: Send + Sync + 'static {
    /// Resolves endpoints/scopes/client for `server` (DCR when needed).
    async fn resolve_plan(
        &self,
        server: &McpServerRecord,
        callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, McpEngineError>;
    /// Exchanges `code` at the token endpoint described by `metadata`.
    /// `profile_secret` is supplied from process memory only.
    async fn exchange(
        &self,
        metadata: &McpOAuthMetadata,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        profile_secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, McpEngineError>;
}

/// Non-secret result of discovery/DCR.
#[derive(Debug, Clone)]
pub struct ResolvedMcpOAuth {
    pub metadata: McpOAuthMetadata,
    pub authorization_endpoint: String,
}

/// The previously registered dynamic client, reusable for a new login
/// when discovery still describes the same issuer/endpoints **and** the
/// client was registered for exactly this callback URL (#520). Reusing
/// it keeps the `client_id` stable across logins, so runs started before
/// a relogin do not fail with client-id drift (#308). Returns the stored
/// (`client_id`, `token_endpoint_auth_method`) when every compared field
/// matches verbatim; None forces a fresh registration.
fn reusable_client_id(
    stored: Option<&McpOAuthMetadata>,
    issuer: &str,
    resource: &str,
    token_endpoint: &str,
    registration_endpoint: Option<&str>,
    callback_url: &str,
) -> Option<(String, Option<String>)> {
    let stored = stored?;
    let client_id = stored.client_id.as_deref()?;
    // Only a dynamically registered client can be reused: an
    // operator-profile client_id has no secret once the profile is
    // removed, so reusing it fails every login (#520 case b).
    if !stored.dynamically_registered || stored.client_profile.is_some() {
        return None;
    }
    if stored.redirect_uri.as_deref() != Some(callback_url) {
        return None;
    }
    if stored.issuer.as_deref() == Some(issuer)
        && stored.resource.as_deref() == Some(resource)
        && stored.token_endpoint.as_deref() == Some(token_endpoint)
        && stored.registration_endpoint.as_deref() == registration_endpoint
    {
        Some((
            client_id.to_owned(),
            stored.token_endpoint_auth_method.clone(),
        ))
    } else {
        None
    }
}

/// Production engine backed by `factory-api`'s SSRF-hardened OAuth client.
pub struct ApiMcpOAuthEngine {
    client: McpOAuthHttpClient,
    registry: Arc<OperatorOAuthClientRegistry>,
}

impl ApiMcpOAuthEngine {
    #[must_use]
    pub fn with_client(
        client: McpOAuthHttpClient,
        registry: Arc<OperatorOAuthClientRegistry>,
    ) -> Self {
        Self { client, registry }
    }
}

#[async_trait]
impl McpOAuthEngine for ApiMcpOAuthEngine {
    async fn resolve_plan(
        &self,
        server: &McpServerRecord,
        callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, McpEngineError> {
        let profile = server
            .oauth_client_profile
            .as_deref()
            .and_then(|p| self.registry.by_profile(p));
        if server.oauth_client_profile.is_some() && profile.is_none() {
            return Err(McpEngineError::ProfileUnavailable);
        }
        let plan = resolve_mcp_oauth_plan(
            &self.client,
            &server.endpoint_url,
            profile,
            server.oauth_scopes.as_deref(),
        )
        .await?;
        // Public-only DCR when discovery gave no client identity.
        // `dynamically_registered`/`redirect_uri` record where the stored
        // client came from, so a later login can reuse it only if it was
        // dynamically registered for the same callback URL (#520).
        let (client_id, auth_method, dynamically_registered, redirect_uri) =
            if let Some(id) = plan.client_id.clone() {
                let method = profile.map_or("none", |p| p.token_endpoint_auth_method.as_str());
                (Some(id), Some(method.to_owned()), false, None)
            } else if let Some((id, method)) = reusable_client_id(
                server.oauth_metadata.as_ref(),
                &plan.issuer,
                &plan.resource,
                &plan.token_endpoint,
                plan.registration_endpoint.as_deref(),
                callback_url,
            ) {
                // Reuse the client registered by the previous login: a fresh
                // registration here would change client_id and break runs
                // already in progress that snapshotted the old one (#308).
                (Some(id), method, true, Some(callback_url.to_owned()))
            } else {
                let reg_url = plan
                    .registration_endpoint
                    .as_deref()
                    .ok_or(McpEngineError::NoClientIdentity)?;
                let reg_url =
                    Url::parse(reg_url).map_err(|_| McpEngineError::InvalidRegistrationEndpoint)?;
                let registered = register_dynamic_client(
                    &self.client,
                    &reg_url,
                    callback_url,
                    plan.scopes.as_deref(),
                )
                .await?;
                (
                    Some(registered.client_id),
                    Some(registered.token_endpoint_auth_method),
                    true,
                    Some(callback_url.to_owned()),
                )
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
                authorization_response_iss_parameter_supported: plan
                    .authorization_response_iss_parameter_supported,
                redirect_uri,
                dynamically_registered,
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
    ) -> Result<ExchangedTokens, McpEngineError> {
        let token_endpoint = metadata
            .token_endpoint
            .as_deref()
            .ok_or(McpEngineError::MissingTokenEndpoint)?;
        let token_url =
            Url::parse(token_endpoint).map_err(|_| McpEngineError::InvalidTokenEndpoint)?;
        let client_id = metadata
            .client_id
            .as_deref()
            .ok_or(McpEngineError::MissingClientId)?;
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
        .map_err(McpEngineError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(issuer: &str) -> McpOAuthMetadata {
        McpOAuthMetadata {
            issuer: Some(issuer.to_owned()),
            resource: Some("https://mcp.example/mcp".to_owned()),
            authorization_endpoint: Some("https://auth.example/authorize".to_owned()),
            token_endpoint: Some("https://auth.example/token".to_owned()),
            registration_endpoint: Some("https://auth.example/register".to_owned()),
            client_id: Some("cid-1".to_owned()),
            client_profile: None,
            token_endpoint_auth_method: Some("none".to_owned()),
            scopes_requested: None,
            scopes_granted: None,
            authorization_response_iss_parameter_supported: None,
            redirect_uri: Some("https://factory.example/callback".to_owned()),
            dynamically_registered: true,
        }
    }

    const CALLBACK: &str = "https://factory.example/callback";

    #[test]
    fn stored_client_id_reused_only_for_identical_endpoints() {
        let meta = stored("https://auth.example");
        let reused = reusable_client_id(
            Some(&meta),
            "https://auth.example",
            "https://mcp.example/mcp",
            "https://auth.example/token",
            Some("https://auth.example/register"),
            CALLBACK,
        );
        assert_eq!(reused.as_ref().map(|(id, _)| id.as_str()), Some("cid-1"));
        assert!(
            reusable_client_id(
                Some(&meta),
                "https://other.example",
                "https://mcp.example/mcp",
                "https://auth.example/token",
                Some("https://auth.example/register"),
                CALLBACK,
            )
            .is_none()
        );
        assert!(
            reusable_client_id(
                Some(&meta),
                "https://auth.example",
                "https://mcp.example/mcp",
                "https://auth.example/other-token",
                Some("https://auth.example/register"),
                CALLBACK,
            )
            .is_none()
        );
        assert!(
            reusable_client_id(
                None,
                "https://auth.example",
                "https://mcp.example/mcp",
                "https://auth.example/token",
                Some("https://auth.example/register"),
                CALLBACK,
            )
            .is_none()
        );
    }

    #[test]
    fn stored_client_id_not_reused_for_a_changed_callback_url() {
        // #520 case (a): the provider registered the client for the old
        // callback URL; a new callback URL must force fresh registration.
        let meta = stored("https://auth.example");
        assert!(
            reusable_client_id(
                Some(&meta),
                "https://auth.example",
                "https://mcp.example/mcp",
                "https://auth.example/token",
                Some("https://auth.example/register"),
                "https://factory.example/other-callback",
            )
            .is_none()
        );
    }

    #[test]
    fn operator_profile_client_id_is_never_reused() {
        // #520 case (b): the stored client came from an operator profile
        // (client_profile set, client_secret_post); once the server's
        // profile is removed there is no secret for it, so it must not
        // be reused even when every other field matches.
        let mut meta = stored("https://auth.example");
        meta.client_profile = Some("github".to_owned());
        meta.token_endpoint_auth_method = Some("client_secret_post".to_owned());
        assert!(
            reusable_client_id(
                Some(&meta),
                "https://auth.example",
                "https://mcp.example/mcp",
                "https://auth.example/token",
                Some("https://auth.example/register"),
                CALLBACK,
            )
            .is_none()
        );
    }

    #[test]
    fn non_dynamic_client_id_is_never_reused() {
        let mut meta = stored("https://auth.example");
        meta.dynamically_registered = false;
        assert!(
            reusable_client_id(
                Some(&meta),
                "https://auth.example",
                "https://mcp.example/mcp",
                "https://auth.example/token",
                Some("https://auth.example/register"),
                CALLBACK,
            )
            .is_none()
        );
    }
}
