//! Host-side credential proxy for sandboxed `omp` LLM calls.
//!
//! The worker holds the real provider API keys; the sandbox only receives a
//! per-task ephemeral token plus per-provider proxy base URLs, delivered via a
//! read-only `models.yml` (see `omp` custom-models docs). The proxy validates
//! the token (provider + model allowlist, expiry, revocation), injects the
//! real provider credential, and streams the upstream response back without
//! buffering it.
//!
//! Spend is bounded by three independent controls: the token expires at the
//! task deadline and is revoked when the task ends (so post-task spend is
//! impossible), and `omp` itself enforces `--max-cost` with the remaining run
//! budget the harness passes it. The proxy additionally rejects any request
//! once the grant is gone.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use factory_core::model::CostUsd;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use url::Url;

/// Maximum LLM request body the proxy buffers to inspect the `model` field.
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Replacement text used when scrubbing secrets from captured output.
pub const REDACTED: &str = "[REDACTED]";

/// LLM provider reachable through the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    Anthropic,
    OpenAi,
    OpenRouter,
    Google,
}

impl Provider {
    pub const ALL: [Self; 4] = [Self::Anthropic, Self::OpenAi, Self::OpenRouter, Self::Google];

    /// Path segment identifying this provider in proxy URLs (`/<segment>/...`).
    #[must_use]
    pub const fn segment(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::OpenRouter => "openrouter",
            Self::Google => "google",
        }
    }

    fn from_segment(segment: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.segment() == segment)
    }

    /// Environment variable holding the real key in the worker process.
    #[must_use]
    pub const fn env_var(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
            Self::OpenRouter => "OPENROUTER_API_KEY",
            Self::Google => "GEMINI_API_KEY",
        }
    }

    /// Fixed upstream origin (no path) requests are forwarded to.
    #[must_use]
    pub const fn default_upstream(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com",
            Self::OpenAi => "https://api.openai.com",
            Self::OpenRouter => "https://openrouter.ai",
            Self::Google => "https://generativelanguage.googleapis.com",
        }
    }

    /// Suffix appended to the proxy origin to form the `baseUrl` given to `omp`.
    #[must_use]
    pub const fn base_url_suffix(self) -> &'static str {
        match self {
            Self::Anthropic => "",
            Self::OpenAi => "/v1",
            Self::OpenRouter => "/api/v1",
            Self::Google => "/v1beta",
        }
    }

    /// Whether `rest` (path after `/<segment>`, no leading slash) is an allowed
    /// upstream route for this provider. Discovery (`models`) routes are read
    /// only; generation routes carry the model allowlist check separately.
    fn route_allowed(self, method: &Method, rest: &str) -> bool {
        if method != Method::GET && method != Method::POST {
            return false;
        }
        match self {
            Self::Anthropic => {
                rest == "v1/messages"
                    || rest == "v1/messages/count_tokens"
                    || rest.starts_with("v1/models")
            }
            Self::OpenAi => {
                rest == "v1/responses"
                    || rest == "v1/chat/completions"
                    || rest == "v1/embeddings"
                    || rest.starts_with("v1/models")
            }
            Self::OpenRouter => {
                rest == "api/v1/responses"
                    || rest == "api/v1/chat/completions"
                    || rest == "api/v1/embeddings"
                    || rest.starts_with("api/v1/models")
                    || rest == "api/v1/images/models"
                    || rest == "api/v1/videos/models"
                    || rest == "api/v1/embeddings/models"
            }
            Self::Google => rest.starts_with("v1beta/models") || rest.starts_with("v1/models"),
        }
    }

    /// Model identifier for an allowed request: from the JSON body, or from
    /// the path for Google (`v1beta/models/<id>:<verb>`).
    fn request_model(self, rest: &str, body_json: Option<&serde_json::Value>) -> Option<String> {
        if matches!(self, Self::Google) {
            let tail = rest
                .strip_prefix("v1beta/models/")
                .or_else(|| rest.strip_prefix("v1/models/"))?;
            let id = tail.split([':', '/']).next().filter(|s| !s.is_empty())?;
            return Some(id.to_owned());
        }
        body_json
            .and_then(|v| v.get("model"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
    }

    /// Headers that authenticate the sandbox to the proxy and must be consumed
    /// (never forwarded upstream).
    fn is_credential_header(name: &str) -> bool {
        matches!(
            name,
            "authorization" | "x-api-key" | "x-goog-api-key" | "api-key"
        )
    }

    fn inject_auth(self, headers: &mut HeaderMap, key: &SecretString) {
        let value = key.expose_secret();
        match self {
            Self::Anthropic => {
                if let Ok(v) = HeaderValue::from_str(&format!("Bearer {value}")) {
                    headers.insert(axum::http::header::AUTHORIZATION, v);
                }
                if let Ok(v) = HeaderValue::from_str(value) {
                    headers.insert(HeaderName::from_static("x-api-key"), v);
                }
            }
            Self::OpenAi | Self::OpenRouter => {
                if let Ok(v) = HeaderValue::from_str(&format!("Bearer {value}")) {
                    headers.insert(axum::http::header::AUTHORIZATION, v);
                }
            }
            Self::Google => {
                if let Ok(v) = HeaderValue::from_str(value) {
                    headers.insert(HeaderName::from_static("x-goog-api-key"), v);
                }
            }
        }
    }
}

/// Real credential + upstream for one provider, held only by the proxy.
#[derive(Clone)]
pub struct ProviderConfig {
    pub provider: Provider,
    pub upstream_base: Url,
    pub api_key: SecretString,
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("provider", &self.provider)
            .field("upstream_base", &self.upstream_base.as_str())
            .field("api_key", &REDACTED)
            .finish()
    }
}

impl ProviderConfig {
    /// Loads every provider whose real key is present in the process env.
    #[must_use]
    pub fn from_env() -> Vec<Self> {
        Provider::ALL
            .iter()
            .filter_map(|&provider| {
                let key = std::env::var(provider.env_var()).ok()?;
                if key.trim().is_empty() {
                    return None;
                }
                let upstream_base = Url::parse(provider.default_upstream()).ok()?;
                Some(Self {
                    provider,
                    upstream_base,
                    api_key: SecretString::from(key),
                })
            })
            .collect()
    }
}

/// What a minted token may do. Cloned out of the grant map under a short lock;
/// never held across `.await`.
#[derive(Debug, Clone)]
struct Grant {
    providers: Vec<Provider>,
    /// Exact request `model` value allowed; `None` allows any model (used
    /// when the harness has no concrete model to pin, e.g. fuzzy selectors).
    allowed_model: Option<String>,
    /// Remaining run budget bound to the token (enforced client-side by
    /// `omp --max-cost`; recorded here for logging/audit).
    budget_usd: CostUsd,
    expires_at: Instant,
    task_label: String,
}

/// RAII revocation handle: dropping it immediately invalidates the token.
pub struct TokenGuard {
    state: Arc<ProxyState>,
    digest: [u8; 32],
    token: String,
}

impl std::fmt::Debug for TokenGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenGuard")
            .field("token", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl TokenGuard {
    /// The ephemeral token value placed in the sandbox `models.yml`.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl Drop for TokenGuard {
    fn drop(&mut self) {
        if let Ok(mut grants) = self.state.grants.lock() {
            grants.remove(&self.digest);
        }
    }
}

#[derive(Debug)]
struct ProxyState {
    configs: HashMap<Provider, ProviderConfig>,
    grants: Mutex<HashMap<[u8; 32], Grant>>,
    client: reqwest::Client,
}

/// Errors starting the credential proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("failed to build proxy HTTP client: {0}")]
    Client(#[from] reqwest::Error),
    #[error("failed to bind proxy listener on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error("failed to read randomness for proxy token: {0}")]
    Random(std::io::Error),
}

/// A running credential proxy bound to loopback.
#[derive(Debug)]
pub struct CredentialProxy {
    state: Arc<ProxyState>,
    addr: SocketAddr,
    providers: Vec<Provider>,
    task: tokio::task::JoinHandle<()>,
}

impl CredentialProxy {
    /// Starts the proxy on `bind` (use port 0 for an ephemeral port).
    pub async fn start(configs: Vec<ProviderConfig>, bind: SocketAddr) -> Result<Self, ProxyError> {
        let providers: Vec<Provider> = configs.iter().map(|c| c.provider).collect();
        let state = Arc::new(ProxyState {
            configs: configs.into_iter().map(|c| (c.provider, c)).collect(),
            grants: Mutex::new(HashMap::new()),
            client: reqwest::Client::builder().build()?,
        });
        let router = Router::new()
            .route("/{*path}", any(handle_request))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|source| ProxyError::Bind { addr: bind, source })?;
        let addr = listener
            .local_addr()
            .map_err(|source| ProxyError::Bind { addr: bind, source })?;
        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router).await {
                tracing::warn!(error = %err, "credential proxy server exited");
            }
        });
        Ok(Self {
            state,
            addr,
            providers,
            task,
        })
    }

    /// Loopback base URL of the proxy (no trailing slash).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Providers that have a real credential configured.
    #[must_use]
    pub fn providers(&self) -> &[Provider] {
        &self.providers
    }

    /// Real key values, for scrubbing captured sandbox output. Never logged.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        self.state
            .configs
            .values()
            .map(|c| c.api_key.expose_secret().to_owned())
            .collect()
    }

    /// Mints a per-task token valid for `ttl` (callers pass the remaining
    /// time to the task deadline). Dropping the returned guard revokes it.
    pub fn mint(
        &self,
        providers: Vec<Provider>,
        allowed_model: Option<String>,
        budget_usd: CostUsd,
        ttl: Duration,
        task_label: String,
    ) -> Result<TokenGuard, ProxyError> {
        let mut raw = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut raw))
            .map_err(ProxyError::Random)?;
        let token = format!("factory-proxy.{}", hex::encode(raw));
        let digest = token_digest(&token);
        let grant = Grant {
            providers: providers
                .into_iter()
                .filter(|p| self.providers.contains(p))
                .collect(),
            allowed_model,
            budget_usd,
            expires_at: Instant::now() + ttl,
            task_label,
        };
        tracing::debug!(
            task = %grant.task_label,
            budget_micros_usd = grant.budget_usd.as_micros(),
            ttl_secs = ttl.as_secs(),
            "minted LLM proxy token"
        );
        if let Ok(mut grants) = self.state.grants.lock() {
            grants.insert(digest, grant);
        }
        Ok(TokenGuard {
            state: Arc::clone(&self.state),
            digest,
            token,
        })
    }
}

impl Drop for CredentialProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn token_digest(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let t = v.strip_prefix("Bearer ").unwrap_or(v).trim();
        if !t.is_empty() {
            return Some(t.to_owned());
        }
    }
    for name in ["x-api-key", "x-goog-api-key", "api-key"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok())
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn error_response(status: StatusCode, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "error": { "message": message, "type": "proxy_error" }
    });
    Response::builder()
        .status(status)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_request(
    State(state): State<Arc<ProxyState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    let mut segments = path.splitn(3, '/');
    let _ = segments.next();
    let Some(provider) = segments.next().and_then(Provider::from_segment) else {
        return error_response(StatusCode::NOT_FOUND, "unknown provider");
    };
    let rest = segments.next().unwrap_or("").to_owned();
    if !provider.route_allowed(&parts.method, &rest) {
        return error_response(StatusCode::NOT_FOUND, "route not allowed");
    }
    let Some(config) = state.configs.get(&provider) else {
        return error_response(StatusCode::NOT_FOUND, "provider not configured");
    };

    // Authenticate + authorize the ephemeral token. The grant is cloned out
    // under a short std Mutex; the guard is never held across an await.
    let Some(token) = extract_token(&parts.headers) else {
        return error_response(StatusCode::UNAUTHORIZED, "missing proxy token");
    };
    let digest = token_digest(&token);
    let grant = {
        let Ok(mut grants) = state.grants.lock() else {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "proxy state poisoned");
        };
        match grants.get(&digest) {
            Some(g) if g.expires_at > Instant::now() => g.clone(),
            Some(_) => {
                grants.remove(&digest);
                return error_response(StatusCode::UNAUTHORIZED, "proxy token expired");
            }
            None => return error_response(StatusCode::UNAUTHORIZED, "invalid proxy token"),
        }
    };
    if !grant.providers.contains(&provider) {
        return error_response(StatusCode::FORBIDDEN, "provider not allowed for this task");
    }

    let body_bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let body_json: Option<serde_json::Value> = if body_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&body_bytes).ok()
    };
    // Model allowlist applies to generation requests (which carry a model);
    // discovery GETs have no model and are allowed under any valid grant.
    if let Some(model) = provider.request_model(&rest, body_json.as_ref())
        && let Some(allowed) = &grant.allowed_model
        && model != *allowed
    {
        tracing::warn!(
            provider = provider.segment(),
            task = %grant.task_label,
            "credential proxy rejected non-allowlisted model"
        );
        return error_response(StatusCode::FORBIDDEN, "model not allowed for this task");
    }

    // Build the upstream request: fixed origin + allowlisted path, real key
    // injected, sandbox credential headers consumed, hop-by-hop headers cut.
    let mut url = config.upstream_base.clone();
    url.set_path(&format!(
        "{}/{}",
        url.path().trim_end_matches('/'),
        rest
    ));
    let query = parts.uri.query().map(|q| {
        q.split('&')
            .filter(|pair| !pair.starts_with("key=") && *pair != "key")
            .collect::<Vec<_>>()
            .join("&")
    });
    url.set_query(query.as_deref().filter(|q| !q.is_empty()));

    let mut upstream_headers = HeaderMap::new();
    for (name, value) in &parts.headers {
        let lower = name.as_str();
        if Provider::is_credential_header(lower)
            || matches!(
                lower,
                "host" | "content-length" | "connection" | "transfer-encoding"
            )
        {
            continue;
        }
        upstream_headers.insert(name.clone(), value.clone());
    }
    provider.inject_auth(&mut upstream_headers, &config.api_key);

    let method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported method"),
    };
    let upstream = match state
        .client
        .request(method, url)
        .headers(upstream_headers)
        .body(body_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(
                provider = provider.segment(),
                task = %grant.task_label,
                error = %err,
                "credential proxy upstream request failed"
            );
            return error_response(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    tracing::info!(
        provider = provider.segment(),
        task = %grant.task_label,
        status = status.as_u16(),
        "credential proxy forwarded LLM request"
    );
    let mut builder = Response::builder().status(status);
    for (name, value) in upstream.headers() {
        let lower = name.as_str();
        if matches!(lower, "content-length" | "connection" | "transfer-encoding") {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from_stream(upstream.bytes_stream()))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "failed to build response"))
}

/// Renders the per-task `models.yml` pointing every configured provider at
/// the proxy with the ephemeral token as its literal `apiKey`. Contains no
/// real provider key.
#[must_use]
pub fn render_models_yml(proxy_base_url: &str, token: &str, providers: &[Provider]) -> String {
    let mut out = String::from("providers:\n");
    for provider in providers {
        out.push_str(&format!(
            "  {}:\n    baseUrl: {}/{}{}\n    apiKey: {}\n",
            provider.segment(),
            proxy_base_url,
            provider.segment(),
            provider.base_url_suffix(),
            token
        ));
    }
    out
}

/// Resolves the grant scope for a harness model selector: an exact
/// `provider/model` selector pins that provider and the model id `omp` will
/// send; anything else (fuzzy name, bare id, `None`) allows every configured
/// provider and pins the literal selector as the request model when present
/// (e.g. OpenRouter-style `vendor/model` ids are sent verbatim).
#[must_use]
pub fn resolve_grant_scope(
    model: Option<&str>,
    available: &[Provider],
) -> (Vec<Provider>, Option<String>) {
    let Some(model) = model else {
        return (available.to_vec(), None);
    };
    if let Some((prefix, rest)) = model.split_once('/')
        && let Some(provider) = Provider::ALL
            .iter()
            .copied()
            .find(|p| p.segment() == prefix || (matches!(p, Provider::Google) && prefix == "gemini"))
        && available.contains(&provider)
    {
        return (vec![provider], Some(rest.to_owned()));
    }
    (available.to_vec(), Some(model.to_owned()))
}

/// Replaces every occurrence of each secret (len >= 4) in `text`.
#[must_use]
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_owned();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret.as_str(), REDACTED);
        }
    }
    out
}

/// Recursively scrubs secret values from JSON string values.
pub fn redact_json_value(value: &mut serde_json::Value, secrets: &[String]) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_secrets(s, secrets);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, secrets);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                redact_json_value(item, secrets);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const REAL_KEY: &str = "sk-real-canary-key-1234567890";

    async fn start_proxy(upstream: &MockServer) -> (CredentialProxy, TokenGuard) {
        let config = ProviderConfig {
            provider: Provider::OpenAi,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
        };
        let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("proxy starts");
        let guard = proxy
            .mint(
                vec![Provider::OpenAi],
                Some("gpt-5.2".to_owned()),
                CostUsd::from_usd_whole(5),
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint");
        (proxy, guard)
    }

    fn chat_body(model: &str) -> String {
        serde_json::json!({ "model": model, "messages": [] }).to_string()
    }

    #[tokio::test]
    async fn injects_real_key_and_forwards_allowed_model() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .and(header("authorization", format!("Bearer {REAL_KEY}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "resp_1", "usage": { "total_tokens": 3 } }),
            ))
            .expect(1)
            .mount(&upstream)
            .await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", format!("Bearer {}", guard.token()))
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("proxied request");
        assert_eq!(resp.status(), 200);
        assert!(guard.token().contains("factory-proxy."));
    }

    #[tokio::test]
    async fn rejects_non_allowlisted_model_and_unknown_token() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&upstream)
            .await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", format!("Bearer {}", guard.token()))
            .body(chat_body("gpt-4o-mini"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = client
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", "Bearer factory-proxy.deadbeef")
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revoked_and_expired_tokens_are_rejected() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&upstream)
            .await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let token = guard.token().to_owned();
        drop(guard);
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", format!("Bearer {token}"))
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let expired = proxy
            .mint(
                vec![Provider::OpenAi],
                None,
                CostUsd::ZERO,
                Duration::ZERO,
                "run/task".to_owned(),
            )
            .expect("mint expired");
        let resp = client
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", format!("Bearer {}", expired.token()))
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_disallowed_route() {
        let upstream = MockServer::start().await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/openai/v1/images/generations", proxy.base_url()))
            .header("authorization", format!("Bearer {}", guard.token()))
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn redaction_scrubs_canary_secret() {
        let text = format!("leaked {REAL_KEY} and factory-proxy.abc123 in output");
        let secrets = vec![REAL_KEY.to_owned(), "factory-proxy.abc123".to_owned()];
        let scrubbed = redact_secrets(&text, &secrets);
        assert!(!scrubbed.contains(REAL_KEY));
        assert!(!scrubbed.contains("factory-proxy.abc123"));
        assert!(scrubbed.contains(REDACTED));
    }

    #[test]
    fn grant_scope_pins_prefixed_provider_and_model() {
        let available = vec![Provider::Anthropic, Provider::OpenRouter];
        let (providers, model) =
            resolve_grant_scope(Some("openrouter/anthropic/claude-sonnet-4.5"), &available);
        assert_eq!(providers, vec![Provider::OpenRouter]);
        assert_eq!(model.as_deref(), Some("anthropic/claude-sonnet-4.5"));

        let (providers, model) = resolve_grant_scope(Some("deepseek/deepseek-v4"), &available);
        assert_eq!(providers, available);
        assert_eq!(model.as_deref(), Some("deepseek/deepseek-v4"));

        let (providers, model) = resolve_grant_scope(None, &available);
        assert_eq!(providers, available);
        assert_eq!(model, None);
    }

    #[test]
    fn models_yml_points_providers_at_proxy_with_token_only() {
        let yml = render_models_yml(
            "http://127.0.0.1:4321",
            "factory-proxy.tok",
            &[Provider::Anthropic, Provider::Google],
        );
        assert!(yml.contains("baseUrl: http://127.0.0.1:4321/anthropic"));
        assert!(yml.contains("baseUrl: http://127.0.0.1:4321/google/v1beta"));
        assert!(yml.contains("apiKey: factory-proxy.tok"));
        assert!(!yml.contains(REAL_KEY));
    }
}
