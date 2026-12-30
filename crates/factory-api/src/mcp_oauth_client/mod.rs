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

pub const MAX_OAUTH_RESPONSE_BYTES: usize = 256 * 1024;

// The one pinned resolver for every outbound HTTP client (issue #139).
use factory_egress::PinnedEgressResolver;

#[derive(Debug, thiserror::Error)]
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
            factory_egress::outbound_client(&factory_egress::ClientTimeouts {
                connect: Duration::from_secs(5),
                total: Some(Duration::from_secs(10)),
                read: None,
            })
            .dns_resolver(Arc::new(resolver(scope)))
            .no_proxy()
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
        client_id: &'a str,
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
                // reqwest basic auth needs client_id separately from the
                // form body, so callers pass it as an argument.
                let (client_id, client_secret) = basic_auth_credentials(client_id, client_secret);
                req = req.basic_auth(client_id, client_secret);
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

#[derive(Default)]
struct TokenWire {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Per-field lenient extraction from a JSON token response object (#521,
/// generalizing #307 item 8): one oddly typed optional field (a `scope`
/// array, a boolean `expires_in`, …) must not discard an otherwise valid
/// response. Each field is read separately: a string field of another
/// type is absent, `expires_in` accepts a number or numeric string, and
/// `scope` accepts a string or an array of strings joined with spaces.
fn token_wire_from_json(value: &serde_json::Value) -> Option<TokenWire> {
    let obj = value.as_object()?;
    let string = |key: &str| {
        obj.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let expires_in = match obj.get("expires_in") {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        Some(_) | None => None,
    };
    let scope = match obj.get("scope") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Array(items)) => {
            let parts: Vec<&str> = items.iter().filter_map(serde_json::Value::as_str).collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" "))
            }
        }
        Some(_) | None => None,
    };
    Some(TokenWire {
        access_token: string("access_token"),
        refresh_token: string("refresh_token"),
        expires_in,
        scope,
        error: string("error"),
        error_description: string("error_description"),
    })
}

/// Form-encodes credentials for `Authorization: Basic` (RFC 6749 §2.3.1:
/// both values are `application/x-www-form-urlencoded` before the header
/// is built). reqwest's `basic_auth` base64s the raw values, so a `:`,
/// `+`, `/`, `=` or space in either value would corrupt the `user:pass`
/// split or be misread by the server. RFC 3986 percent-encoding is a
/// valid form encoding here: every byte a form decoder must recover is
/// either left unreserved or percent-escaped.
fn basic_auth_credentials(
    client_id: &str,
    client_secret: Option<&SecretString>,
) -> (String, Option<String>) {
    (
        factory_core::percent_encoding::encode_rfc3986(client_id.as_bytes()),
        client_secret.map(|secret| {
            factory_core::percent_encoding::encode_rfc3986(secret.expose_secret().as_bytes())
        }),
    )
}

pub(crate) fn parse_token_response(
    status: reqwest::StatusCode,
    bytes: &[u8],
) -> Result<TokenResponse, TokenCallError> {
    // GitHub may return form-encoded on some paths; support it as
    // fallback, but only for non-JSON bodies: a JSON body that is not an
    // object is a real parse error, not form data, and re-parsing it as
    // such would report a valid response as missing its access token.
    let parsed_json = serde_json::from_slice::<serde_json::Value>(bytes).ok();
    let wire: TokenWire = if let Some(value) = parsed_json {
        token_wire_from_json(&value).ok_or_else(|| {
            TokenCallError::Transient("token response is not a JSON object".to_owned())
        })?
    } else {
        let text = String::from_utf8_lossy(bytes);
        let mut map = HashMap::new();
        for pair in text.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_owned(), factory_core::percent_encoding::decode_form(v));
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
        // #307.9: error_description is remote-controlled and later stored
        // in PostgreSQL TEXT: strip controls (NUL would reject the UPDATE
        // and make a permanent rejection retryable) and bound its length.
        let reason_raw = wire.error_description.as_deref().unwrap_or(err);
        let reason_sanitized: String = reason_raw
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let reason = reason_sanitized.as_str();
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

pub(crate) async fn read_capped(resp: reqwest::Response) -> Result<Vec<u8>, McpOAuthError> {
    factory_egress::read_body_capped(resp, MAX_OAUTH_RESPONSE_BYTES)
        .await
        .map_err(|err| match err {
            factory_egress::BodyReadError::TooLarge => {
                McpOAuthError::Transient("oauth response too large".to_owned())
            }
            factory_egress::BodyReadError::Failed(inner) => {
                McpOAuthError::Transient(inner.to_string())
            }
        })
}

/// Longest token lifetime taken from a token endpoint; larger values are capped, not rejected,
/// because the code or refresh token that bought the response is already spent.
const MAX_TOKEN_LIFETIME: TimeDelta = TimeDelta::days(3650);
/// Conservative lifetime assumed when a token response omits `expires_in`
/// but carries a refresh token (RFC 6749 makes the field optional).
const DEFAULT_TOKEN_LIFETIME: TimeDelta = TimeDelta::hours(1);

pub(crate) fn expires_at(
    expires_in: Option<u64>,
    has_refresh_token: bool,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    // RFC 6749 makes `expires_in` optional. Without it the token is not
    // "never expiring": if a refresh token exists, assume a conservative
    // lifetime so the worker actually refreshes it instead of handing out
    // a dead token forever. Without a refresh token there is nothing to
    // refresh with, so keep the unknown-expiry representation.
    let Some(expires_in) = expires_in else {
        return has_refresh_token.then(|| now + DEFAULT_TOKEN_LIFETIME);
    };
    let lifetime = i64::try_from(expires_in)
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
        .post_token(token_endpoint, client_id, form, client_secret, auth_method)
        .await
        .map_err(|e| match e {
            TokenCallError::Rejected(m) => McpOAuthError::Rejected(m),
            TokenCallError::Transient(m) => McpOAuthError::Transient(m),
        })?;
    Ok(ExchangedTokens {
        token_expires_at: expires_at(tok.expires_in, tok.refresh_token.is_some(), Utc::now()),
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        scopes_granted: tok.scope,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials_are_form_encoded() {
        let secret = SecretString::from("s3cr3t:with+special/chars= and space");
        let (id, secret) = basic_auth_credentials("id:with:colons", Some(&secret));
        assert_eq!(id, "id%3Awith%3Acolons");
        assert_eq!(
            secret.as_deref(),
            Some("s3cr3t%3Awith%2Bspecial%2Fchars%3D%20and%20space")
        );
        assert_eq!(
            basic_auth_credentials("plain-id_1", None),
            ("plain-id_1".to_owned(), None)
        );
    }
}
