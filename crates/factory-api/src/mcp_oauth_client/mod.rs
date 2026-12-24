//! SSRF-hardened MCP OAuth 2.1 client (discovery, DCR, exchange, refresh).
//! Secrets live only in memory; never logged or persisted by this module.

mod discovery;
mod refresh;
mod register;

pub use discovery::{McpOAuthPlan, resolve_mcp_oauth_plan, resolve_mcp_oauth_plan_for_url};
pub use refresh::HttpMcpTokenRefresher;
pub use register::{RegisteredMcpClient, register_dynamic_client};

use std::collections::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use factory_core::egress::{AddressScope, EgressNetworkPolicy};
use factory_core::mcp_oauth::TokenEndpointAuthMethod;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

pub const MAX_OAUTH_RESPONSE_BYTES: usize = 256 * 1024;

/// Pinned DNS resolver delegating to `factory_core::egress::resolve_validated_addrs`.
/// It never learns the port, so the caller picks `scope` from the request URL.
#[derive(Debug)]
pub struct PinnedEgressResolver {
    scope: AddressScope,
    #[cfg(any(test, feature = "test-support"))]
    overrides: Option<HashMap<(String, u16), SocketAddr>>,
    #[cfg(not(any(test, feature = "test-support")))]
    #[allow(dead_code)] // cfg-symmetry placeholder; read only under test-support
    overrides: Option<std::convert::Infallible>,
}

impl PinnedEgressResolver {
    #[must_use]
    pub fn new(scope: AddressScope) -> Self {
        Self {
            scope,
            overrides: None,
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn with_test_overrides(
        scope: AddressScope,
        overrides: HashMap<(String, u16), SocketAddr>,
    ) -> Self {
        Self {
            scope,
            overrides: Some(overrides),
        }
    }
}

impl reqwest::dns::Resolve for PinnedEgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let scope = self.scope;
        #[cfg(any(test, feature = "test-support"))]
        let overrides = self.overrides.clone();
        Box::pin(async move {
            #[cfg(any(test, feature = "test-support"))]
            if let Some(map) = &overrides {
                let pinned: Vec<SocketAddr> = map
                    .iter()
                    .filter(|((h, _), _)| h.eq_ignore_ascii_case(&host))
                    .map(|(_, a)| *a)
                    .collect();
                if !pinned.is_empty() {
                    return Ok(Box::new(pinned.into_iter()) as reqwest::dns::Addrs);
                }
            }
            // Port 0: reqwest fills in the port from the URL.
            let addrs = factory_core::egress::resolve_validated_addrs(scope, &host, 0)
                .await
                .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(e.to_string()))?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum McpOAuthError {
    #[error("mcp oauth discovery failed: {0}")]
    Discovery(String),
    #[error("mcp oauth registration failed: {0}")]
    Registration(String),
    #[error("mcp oauth token exchange rejected: {0}")]
    Rejected(String),
    #[error("mcp oauth transient failure: {0}")]
    Transient(String),
    #[error("mcp oauth client configuration failed: {0}")]
    Config(String),
}

/// Token endpoint success (secrets redacted in Debug by construction: no Debug derive).
pub struct ExchangedTokens {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub scopes_granted: Option<String>,
}
impl ExchangedTokens {
    #[must_use]
    pub fn has_refresh_token(&self) -> bool {
        self.refresh_token.is_some()
    }
}
impl std::fmt::Debug for ExchangedTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangedTokens")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_expires_at", &self.token_expires_at)
            .field("scopes_granted", &self.scopes_granted)
            .finish()
    }
}

#[derive(Clone)]
pub struct McpOAuthHttpClient {
    /// Resolves to public addresses only.
    public_http: reqwest::Client,
    /// May resolve to private addresses; only for allowlisted `host:port`s.
    private_http: reqwest::Client,
    policy: EgressNetworkPolicy,
    allow_http_for_tests: bool,
    /// Test pins: literal `host:port`s listed here stand in for public endpoints.
    #[cfg(any(test, feature = "test-support"))]
    test_pins: Vec<(String, u16)>,
}

impl std::fmt::Debug for McpOAuthHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpOAuthHttpClient").finish_non_exhaustive()
    }
}

impl McpOAuthHttpClient {
    /// Production client: pinned egress, no redirects/proxy, 5s connect / 10s total.
    /// # Errors
    /// [`McpOAuthError::Config`] if the HTTP client cannot be built.
    pub fn new(policy: EgressNetworkPolicy) -> Result<Self, McpOAuthError> {
        Self::build(policy, false, PinnedEgressResolver::new)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    #[allow(clippy::expect_used)]
    /// # Panics
    /// Panics if the test HTTP client cannot be built.
    pub fn with_test_overrides(
        policy: EgressNetworkPolicy,
        overrides: HashMap<(String, u16), SocketAddr>,
    ) -> Self {
        let test_pins = overrides.keys().cloned().collect();
        let mut client = Self::build(policy, true, move |scope| {
            PinnedEgressResolver::with_test_overrides(scope, overrides.clone())
        })
        .expect("test http client builds");
        client.test_pins = test_pins;
        client
    }

    fn build(
        policy: EgressNetworkPolicy,
        allow_http_for_tests: bool,
        resolver: impl Fn(AddressScope) -> PinnedEgressResolver,
    ) -> Result<Self, McpOAuthError> {
        let http = |scope| {
            reqwest::Client::builder()
                .dns_resolver(Arc::new(resolver(scope)))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| McpOAuthError::Config(e.to_string()))
        };
        Ok(Self {
            public_http: http(AddressScope::Public)?,
            private_http: http(AddressScope::PrivateAllowed)?,
            policy,
            allow_http_for_tests,
            #[cfg(any(test, feature = "test-support"))]
            test_pins: Vec::new(),
        })
    }

    /// Validates `url` and returns the only client that may send to it.
    pub(crate) fn check_url(&self, url: &url::Url) -> Result<&reqwest::Client, McpOAuthError> {
        let ok = url.scheme() == "https" || (self.allow_http_for_tests && url.scheme() == "http");
        if !ok || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some()
        {
            return Err(McpOAuthError::Discovery(format!(
                "invalid oauth url `{url}`"
            )));
        }
        #[cfg(any(test, feature = "test-support"))]
        if self.test_pins.iter().any(|(host, port)| {
            url.host_str() == Some(host.as_str()) && url.port_or_known_default() == Some(*port)
        }) {
            return Ok(&self.public_http);
        }
        match self.policy.scope_for_url(url) {
            Ok(AddressScope::Public) => Ok(&self.public_http),
            Ok(AddressScope::PrivateAllowed) => Ok(&self.private_http),
            Err(e) => Err(McpOAuthError::Discovery(format!("oauth url refused: {e}"))),
        }
    }

    /// GET whose body is left unread: callers that need it use [`read_capped`].
    pub(crate) async fn get(&self, url: &url::Url) -> Result<reqwest::Response, McpOAuthError> {
        self.check_url(url)?
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| McpOAuthError::Transient(e.without_url().to_string()))
    }

    pub(crate) async fn http_post_json<T: serde::Serialize>(
        &self,
        url: &url::Url,
        body: &T,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), McpOAuthError> {
        let resp = self
            .check_url(url)?
            .post(url.clone())
            .json(body)
            .send()
            .await
            .map_err(|e| McpOAuthError::Transient(e.without_url().to_string()))?;
        let status = resp.status();
        let bytes = read_capped(resp).await?;
        Ok((status, bytes))
    }

    /// POST form to a token endpoint; classifies errors for refresh/exchange callers.
    pub(crate) async fn post_token<'a>(
        &self,
        token_endpoint: &url::Url,
        mut form: Vec<(&'a str, &'a str)>,
        client_secret: Option<&'a SecretString>,
        auth_method: TokenEndpointAuthMethod,
    ) -> Result<TokenResponse, TokenCallError> {
        let mut req = self
            .check_url(token_endpoint)
            .map_err(|e| TokenCallError::Transient(e.to_string()))?
            .post(token_endpoint.clone())
            .header(reqwest::header::ACCEPT, "application/json");
        match auth_method {
            TokenEndpointAuthMethod::None => {}
            TokenEndpointAuthMethod::ClientSecretPost => {
                if let Some(secret) = client_secret {
                    form.push(("client_secret", secret.expose_secret()));
                }
            }
            TokenEndpointAuthMethod::ClientSecretBasic => {
                // client_id is in the form; reqwest basic auth needs it separately — caller
                // duplicates it into the form, so pull it back out here.
                let client_id = form
                    .iter()
                    .find(|(k, _)| *k == "client_id")
                    .map(|(_, v)| *v)
                    .unwrap_or_default();
                req = req.basic_auth(
                    client_id,
                    client_secret.map(secrecy::ExposeSecret::expose_secret),
                );
            }
        }
        // `form()` replaces the whole body, so call it once, with every field in place.
        let resp = req
            .form(&form)
            .send()
            .await
            .map_err(|e| TokenCallError::Transient(e.without_url().to_string()))?;
        let status = resp.status();
        let bytes = read_capped(resp)
            .await
            .map_err(|e| TokenCallError::Transient(e.to_string()))?;
        parse_token_response(status, &bytes)
    }
}

pub(crate) enum TokenCallError {
    Rejected(String),
    Transient(String),
}

pub(crate) struct TokenResponse {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub expires_in: Option<u64>,
    pub scope: Option<String>,
}

#[derive(Deserialize)]
struct TokenWire {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub(crate) fn parse_token_response(
    status: reqwest::StatusCode,
    bytes: &[u8],
) -> Result<TokenResponse, TokenCallError> {
    // GitHub may return form-encoded on some paths; support it as fallback.
    let wire: TokenWire = if let Ok(w) = serde_json::from_slice::<TokenWire>(bytes) {
        w
    } else {
        let text = String::from_utf8_lossy(bytes);
        let mut map = HashMap::new();
        for pair in text.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_owned(), urlencoding_decode(v));
            }
        }
        TokenWire {
            access_token: map.get("access_token").cloned(),
            refresh_token: map.get("refresh_token").cloned(),
            expires_in: map.get("expires_in").and_then(|v| v.parse().ok()),
            scope: map.get("scope").cloned(),
            error: map.get("error").cloned(),
            error_description: map.get("error_description").cloned(),
        }
    };
    if let Some(err) = wire.error.as_deref().filter(|e| !e.is_empty()) {
        let reason = wire.error_description.as_deref().unwrap_or(err);
        // 200-body errors (GitHub) and 400/401 are rejections; invalid_grant always rejected.
        if status.is_success()
            || err == "invalid_grant"
            || status == reqwest::StatusCode::BAD_REQUEST
            || status == reqwest::StatusCode::UNAUTHORIZED
        {
            return Err(TokenCallError::Rejected(format!("{err}: {reason}")));
        }
        return Err(TokenCallError::Transient(format!("{err}: {reason}")));
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        return Err(TokenCallError::Transient(format!(
            "token endpoint returned {status}"
        )));
    }
    if !status.is_success() {
        return Err(TokenCallError::Rejected(format!(
            "token endpoint returned {status}"
        )));
    }
    let access = wire.access_token.filter(|s| !s.is_empty()).ok_or_else(|| {
        TokenCallError::Transient("token response missing access_token".to_owned())
    })?;
    Ok(TokenResponse {
        access_token: SecretString::from(access),
        refresh_token: wire
            .refresh_token
            .filter(|s| !s.is_empty())
            .map(SecretString::from),
        expires_in: wire.expires_in,
        scope: wire.scope,
    })
}

fn urlencoding_decode(v: &str) -> String {
    // Minimal percent/+ decoding for form-encoded token bodies.
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        match byte {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .unwrap_or("");
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                } else {
                    out.push(byte);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, McpOAuthError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > MAX_OAUTH_RESPONSE_BYTES)
    {
        return Err(McpOAuthError::Transient(
            "oauth response too large".to_owned(),
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| McpOAuthError::Transient(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_OAUTH_RESPONSE_BYTES {
            return Err(McpOAuthError::Transient(
                "oauth response too large".to_owned(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Longest token lifetime taken from a token endpoint; larger values are capped, not rejected,
/// because the code or refresh token that bought the response is already spent.
const MAX_TOKEN_LIFETIME: TimeDelta = TimeDelta::days(3650);

pub(crate) fn expires_at(expires_in: Option<u64>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let lifetime = i64::try_from(expires_in?)
        .ok()
        .and_then(TimeDelta::try_seconds)
        .map_or(MAX_TOKEN_LIFETIME, |d| d.min(MAX_TOKEN_LIFETIME));
    now.checked_add_signed(lifetime)
}

/// Exchange an authorization code (used by the web callback in #109 and tests here).
/// # Errors
/// Returns [`McpOAuthError`] on rejection or transient failure.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_authorization_code(
    client: &McpOAuthHttpClient,
    token_endpoint: &url::Url,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    client_id: &str,
    client_secret: Option<&SecretString>,
    auth_method: TokenEndpointAuthMethod,
    resource: Option<&str>,
) -> Result<ExchangedTokens, McpOAuthError> {
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
        ("client_id", client_id),
    ];
    if let Some(r) = resource {
        form.push(("resource", r));
    }
    let tok = client
        .post_token(token_endpoint, form, client_secret, auth_method)
        .await
        .map_err(|e| match e {
            TokenCallError::Rejected(m) => McpOAuthError::Rejected(m),
            TokenCallError::Transient(m) => McpOAuthError::Transient(m),
        })?;
    Ok(ExchangedTokens {
        token_expires_at: expires_at(tok.expires_in, Utc::now()),
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        scopes_granted: tok.scope,
    })
}
