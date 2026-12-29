//! Operator OAuth client registry (`FACTORY_MCP_OAUTH_CLIENTS`), scope
//! precedence, and the worker token-refresher contract. No HTTP here.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::egress::{EgressNetworkPolicy, parse_egress_allowlist};
use crate::mcp::{McpEndpointUrl, McpValidationError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenEndpointAuthMethod {
    None,
    ClientSecretPost,
    ClientSecretBasic,
}

impl TokenEndpointAuthMethod {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretPost => "client_secret_post",
            Self::ClientSecretBasic => "client_secret_basic",
        }
    }
}

/// Operator-configured OAuth client profile. Never persisted to DB.
pub struct OperatorOAuthClient {
    pub profile: String,
    /// Matched verbatim against PRM `authorization_servers`.
    pub issuer: String,
    pub authorization_endpoint: Option<McpEndpointUrl>,
    pub token_endpoint: Option<McpEndpointUrl>,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    pub send_scopes: bool,
    pub default_scopes: Option<String>,
}

impl std::fmt::Debug for OperatorOAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorOAuthClient")
            .field("profile", &self.profile)
            .field("issuer", &self.issuer)
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("send_scopes", &self.send_scopes)
            .field("default_scopes", &self.default_scopes)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OperatorRegistryError {
    #[error("invalid FACTORY_MCP_OAUTH_CLIENTS JSON: {0}")]
    InvalidJson(String),
    #[error("invalid operator OAuth profile: {0}")]
    InvalidProfile(String),
}

#[derive(Debug, Default)]
pub struct OperatorOAuthClientRegistry {
    clients: Vec<OperatorOAuthClient>,
}

/// Rejects secret/auth-method combinations that can never authenticate:
/// a secret with method `none` is never sent, and post/basic without a
/// secret sends nothing either. Both only fail later at the token
/// endpoint, so they are refused at parse time.
///
/// # Errors
/// [`OperatorRegistryError::InvalidProfile`] on either contradiction.
fn check_secret_auth(
    profile: &str,
    auth_method: TokenEndpointAuthMethod,
    has_secret: bool,
) -> Result<(), OperatorRegistryError> {
    match (auth_method, has_secret) {
        (TokenEndpointAuthMethod::None, true) => {
            Err(OperatorRegistryError::InvalidProfile(format!(
                "profile `{profile}`: client_secret requires token_endpoint_auth_method client_secret_post or client_secret_basic"
            )))
        }
        (
            TokenEndpointAuthMethod::ClientSecretPost | TokenEndpointAuthMethod::ClientSecretBasic,
            false,
        ) => Err(OperatorRegistryError::InvalidProfile(format!(
            "profile `{profile}`: token_endpoint_auth_method {} requires client_secret",
            auth_method.as_str()
        ))),
        (TokenEndpointAuthMethod::None, false)
        | (
            TokenEndpointAuthMethod::ClientSecretPost | TokenEndpointAuthMethod::ClientSecretBasic,
            true,
        ) => Ok(()),
    }
}

impl OperatorOAuthClientRegistry {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            clients: Vec::new(),
        }
    }

    /// Parses `FACTORY_MCP_OAUTH_CLIENTS` (JSON array).
    /// # Errors
    /// Rejects malformed JSON, duplicate profiles/issuers, empty profile or
    /// `client_id`, non-HTTPS endpoints, half-specified endpoint pairs, and
    /// contradictory secret/auth-method combinations (a secret that would
    /// never be sent, or post/basic without a secret).
    pub fn parse(json: &str) -> Result<Self, OperatorRegistryError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            profile: String,
            issuer: String,
            authorization_endpoint: Option<String>,
            token_endpoint: Option<String>,
            client_id: String,
            client_secret: Option<String>,
            token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
            #[serde(default = "default_true")]
            send_scopes: bool,
            default_scopes: Option<String>,
        }
        fn default_true() -> bool {
            true
        }

        if json.trim().is_empty() {
            return Ok(Self::empty());
        }
        let wires: Vec<Wire> = serde_json::from_str(json)
            .map_err(|e| OperatorRegistryError::InvalidJson(e.to_string()))?;
        if wires.len() > 64 {
            return Err(OperatorRegistryError::InvalidProfile(
                "too many profiles".to_owned(),
            ));
        }
        let mut clients = Vec::with_capacity(wires.len());
        for wire in wires {
            if wire.profile.trim().is_empty() || wire.profile.contains(char::is_whitespace) {
                return Err(OperatorRegistryError::InvalidProfile(
                    "profile must be non-empty without whitespace".to_owned(),
                ));
            }
            if wire.issuer.trim().is_empty() || wire.client_id.trim().is_empty() {
                return Err(OperatorRegistryError::InvalidProfile(
                    "issuer and client_id must be non-empty".to_owned(),
                ));
            }
            if clients
                .iter()
                .any(|c: &OperatorOAuthClient| c.profile == wire.profile)
            {
                return Err(OperatorRegistryError::InvalidProfile(format!(
                    "duplicate profile `{}`",
                    wire.profile
                )));
            }
            if clients
                .iter()
                .any(|c: &OperatorOAuthClient| c.issuer == wire.issuer)
            {
                return Err(OperatorRegistryError::InvalidProfile(format!(
                    "duplicate issuer `{}`",
                    wire.issuer
                )));
            }
            let parse_ep =
                |raw: &Option<String>| -> Result<Option<McpEndpointUrl>, OperatorRegistryError> {
                    raw.as_deref()
                        .map(|s| {
                            McpEndpointUrl::parse(s).map_err(|e: McpValidationError| {
                                OperatorRegistryError::InvalidProfile(e.to_string())
                            })
                        })
                        .transpose()
                };
            let authorization_endpoint = parse_ep(&wire.authorization_endpoint)?;
            let token_endpoint = parse_ep(&wire.token_endpoint)?;
            if authorization_endpoint.is_some() != token_endpoint.is_some() {
                return Err(OperatorRegistryError::InvalidProfile(format!(
                    "profile `{}`: authorization_endpoint and token_endpoint must be set together",
                    wire.profile
                )));
            }
            let auth_method = wire
                .token_endpoint_auth_method
                .unwrap_or(TokenEndpointAuthMethod::None);
            // A secret with method `none` is never sent, and post/basic
            // without a secret sends nothing either: both combinations
            // only fail later at the token endpoint, so reject them here.
            let has_secret = wire.client_secret.as_ref().is_some_and(|s| !s.is_empty());
            check_secret_auth(&wire.profile, auth_method, has_secret)?;
            clients.push(OperatorOAuthClient {
                profile: wire.profile,
                issuer: wire.issuer,
                authorization_endpoint,
                token_endpoint,
                client_id: wire.client_id,
                client_secret: wire.client_secret.map(SecretString::from),
                token_endpoint_auth_method: auth_method,
                send_scopes: wire.send_scopes,
                default_scopes: wire.default_scopes.filter(|s| !s.trim().is_empty()),
            });
        }
        Ok(Self { clients })
    }

    #[must_use]
    pub fn by_profile(&self, profile: &str) -> Option<&OperatorOAuthClient> {
        self.clients.iter().find(|c| c.profile == profile)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum McpScopeError {
    #[error("oauth scopes configured but profile `{profile}` has send_scopes=false")]
    ScopesSentButDisabled { profile: String },
}

/// Resolves the `scope` parameter to send (or omit).
/// # Errors
/// [`McpScopeError::ScopesSentButDisabled`] when `send_scopes=false` but server scopes are non-empty.
pub fn resolve_oauth_scopes(
    profile: Option<&OperatorOAuthClient>,
    server_scopes: Option<&str>,
    prm_scopes_supported: Option<&[String]>,
) -> Result<Option<String>, McpScopeError> {
    let server = server_scopes.map(str::trim).filter(|s| !s.is_empty());
    if let Some(p) = profile
        && !p.send_scopes
    {
        return match server {
            Some(_) => Err(McpScopeError::ScopesSentButDisabled {
                profile: p.profile.clone(),
            }),
            None => Ok(None),
        };
    }
    if let Some(s) = server {
        return Ok(Some(s.to_owned()));
    }
    if let Some(p) = profile
        && let Some(d) = p
            .default_scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Ok(Some(d.to_owned()));
    }
    match prm_scopes_supported {
        Some(scopes) if !scopes.is_empty() => Ok(Some(scopes.join(" "))),
        _ => Ok(None),
    }
}

/// Operator MCP settings, parsed once by the composition root and injected
/// into every role that talks to MCP servers or their authorization servers.
#[derive(Debug, Clone, Default)]
pub struct McpOperatorConfig {
    /// Egress policy carrying `FACTORY_MCP_PRIVATE_ALLOWLIST`.
    pub egress_policy: EgressNetworkPolicy,
    /// Profiles from `FACTORY_MCP_OAUTH_CLIENTS`.
    pub oauth_clients: Arc<OperatorOAuthClientRegistry>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum McpOperatorConfigError {
    #[error("invalid FACTORY_MCP_PRIVATE_ALLOWLIST: {0}")]
    PrivateAllowlist(String),
    #[error(transparent)]
    OAuthClients(#[from] OperatorRegistryError),
}

impl McpOperatorConfig {
    /// Parses the raw option values; an absent option means "none configured".
    ///
    /// # Errors
    /// [`McpOperatorConfigError`] when either value is malformed.
    pub fn parse(
        private_allowlist: Option<&str>,
        oauth_clients: Option<&SecretString>,
    ) -> Result<Self, McpOperatorConfigError> {
        let private_allowlist = private_allowlist
            .map(parse_egress_allowlist)
            .transpose()
            .map_err(|e| McpOperatorConfigError::PrivateAllowlist(e.to_string()))?
            .unwrap_or_default();
        let oauth_clients = oauth_clients
            .map(|raw| OperatorOAuthClientRegistry::parse(raw.expose_secret()))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            egress_policy: EgressNetworkPolicy::new(private_allowlist),
            oauth_clients: Arc::new(oauth_clients),
        })
    }
}

pub struct McpTokenRefreshRequest {
    pub token_endpoint: McpEndpointUrl,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    pub refresh_token: SecretString,
    pub resource: String,
}

impl std::fmt::Debug for McpTokenRefreshRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpTokenRefreshRequest")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("refresh_token", &"[REDACTED]")
            .field("resource", &self.resource)
            .finish()
    }
}

pub struct McpRefreshedTokens {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub token_expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for McpRefreshedTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpRefreshedTokens")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_expires_at", &self.token_expires_at)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum McpRefreshError {
    /// Provider rejected the refresh (e.g. revoked token) — non-retryable.
    #[error("oauth refresh rejected: {reason}")]
    Rejected { reason: String },
    /// Transient failure — retryable.
    #[error("oauth refresh transient failure: {reason}")]
    Transient { reason: String },
}

#[async_trait]
pub trait McpTokenRefresher: Send + Sync + 'static {
    async fn refresh(
        &self,
        req: &McpTokenRefreshRequest,
    ) -> Result<McpRefreshedTokens, McpRefreshError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"[{"profile":"github","issuer":"https://github.com/login/oauth","authorization_endpoint":"https://github.com/login/oauth/authorize","token_endpoint":"https://github.com/login/oauth/access_token","client_id":"cid","client_secret":"super-secret","token_endpoint_auth_method":"client_secret_post","default_scopes":"repo"}]"#;

    #[test]
    fn registry_verbatim_issuer_and_redacted_debug() {
        let reg = OperatorOAuthClientRegistry::parse(JSON).unwrap();
        assert!(reg.by_profile("github").is_some());
        let dbg = format!("{:?}", reg.by_profile("github").unwrap());
        assert!(!dbg.contains("super-secret"), "{dbg}");
    }

    #[test]
    fn registry_rejects_dup_and_half_pair() {
        let dup = r#"[{"profile":"a","issuer":"https://x.example.com","client_id":"1"},{"profile":"b","issuer":"https://x.example.com","client_id":"2"}]"#;
        assert!(OperatorOAuthClientRegistry::parse(dup).is_err());
        let half = r#"[{"profile":"a","issuer":"https://x.example.com","client_id":"1","authorization_endpoint":"https://x.example.com/auth"}]"#;
        assert!(OperatorOAuthClientRegistry::parse(half).is_err());
        assert!(OperatorOAuthClientRegistry::parse("[]").unwrap().is_empty());
    }

    #[test]
    fn registry_rejects_contradictory_secret_and_auth_method() {
        // Secret but no auth method: the secret would never be sent.
        let secret_without_method = r#"[{"profile":"a","issuer":"https://x.example.com","client_id":"1","client_secret":"s"}]"#;
        assert!(OperatorOAuthClientRegistry::parse(secret_without_method).is_err());
        // Post/basic without a secret: nothing to send.
        for method in ["client_secret_post", "client_secret_basic"] {
            let without_secret = format!(
                r#"[{{"profile":"a","issuer":"https://x.example.com","client_id":"1","token_endpoint_auth_method":"{method}"}}]"#
            );
            assert!(
                OperatorOAuthClientRegistry::parse(&without_secret).is_err(),
                "{method} without a secret must be rejected"
            );
        }
        // A public client (no secret, method none) still parses.
        let public = r#"[{"profile":"a","issuer":"https://x.example.com","client_id":"1"}]"#;
        assert!(OperatorOAuthClientRegistry::parse(public).is_ok());
    }

    #[test]
    fn scope_precedence() {
        let reg = OperatorOAuthClientRegistry::parse(JSON).unwrap();
        let gh = reg.by_profile("github").unwrap();
        // server scopes win over profile defaults
        assert_eq!(
            resolve_oauth_scopes(Some(gh), Some("read"), None).unwrap(),
            Some("read".to_owned())
        );
        assert_eq!(
            resolve_oauth_scopes(Some(gh), None, None).unwrap(),
            Some("repo".to_owned())
        );
        let prm = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(
            resolve_oauth_scopes(None, None, Some(&prm)).unwrap(),
            Some("a b".to_owned())
        );
        assert_eq!(resolve_oauth_scopes(None, None, None).unwrap(), None);
        // send_scopes=false
        let no_scopes = r#"[{"profile":"app","issuer":"https://app.example.com","client_id":"1","send_scopes":false}]"#;
        let reg2 = OperatorOAuthClientRegistry::parse(no_scopes).unwrap();
        let app = reg2.by_profile("app").unwrap();
        assert_eq!(
            resolve_oauth_scopes(Some(app), None, Some(&prm)).unwrap(),
            None
        );
        assert!(resolve_oauth_scopes(Some(app), Some("read"), None).is_err());
    }
}
