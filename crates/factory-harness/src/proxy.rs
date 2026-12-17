//! Host-side credential proxy for sandboxed `omp` LLM calls.
//!
//! The worker holds the real provider API keys; the sandbox only receives a
//! per-task ephemeral token plus per-provider proxy base URLs, delivered via a
//! read-only `models.yml` (see `omp` custom-models docs). The proxy validates
//! the token (provider + model allowlist, expiry, revocation), injects the
//! real provider credential, and streams the upstream response back without
//! buffering it.
//!
//! Spend is bounded by several independent controls: the token expires at
//! the task deadline and is revoked (with in-flight cancellation) when the
//! task ends, `omp` itself enforces `--max-cost` with the remaining run
//! budget the harness passes it, and each grant carries hard v1 caps on
//! request count, concurrent in-flight requests, and buffered request-body
//! size. USD spend tracked by the proxy is **soft/post-hoc only**: it sums
//! provider-reported `usage.cost` (e.g. OpenRouter) observed in response
//! bodies and refuses further requests once it exceeds the grant budget; it
//! cannot price token-only usage reports. Long-term, this tracked cost
//! should replace `parse_omp_json_stdout` as the source of truth for
//! `TaskOutcome.cost_usd`, since a compromised agent can spoof stdout.
//!
//! The sandbox itself has no network namespace access (see `bwrap` harness):
//! its only route out is a per-task Unix socket served by
//! [`TokenGuard::serve_task_socket`], bridged to a loopback port inside the
//! sandbox. On that socket, provider routes are implicitly authenticated by
//! the socket's grant, and `CONNECT` tunnels are opened only to the grant's
//! egress allowlist (e.g. MCP server endpoints) — everything else is refused.

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use factory_core::model::CostUsd;
use futures_util::StreamExt as _;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

/// One allowlisted egress endpoint for `CONNECT` tunnels: an exact host or
/// a `*.suffix` wildcard, with an optional port (default 443).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EgressHost {
    host: String,
    port: Option<u16>,
    wildcard: bool,
}

impl EgressHost {
    /// Parses `host`, `host:port`, `*.suffix`, or `*.suffix:port`.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let raw = raw.trim();
        let invalid = || ProxyError::InvalidEgress(raw.to_owned());
        if raw.is_empty() || raw.contains('/') || raw.contains(char::is_whitespace) {
            return Err(invalid());
        }
        let (wildcard, rest) = match raw.strip_prefix("*.") {
            Some(suffix) => (true, suffix),
            None => (false, raw),
        };
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (
                h,
                Some(p.parse::<u16>().map_err(|_| invalid())?),
            ),
            None => (rest, None),
        };
        if host.is_empty() || host.contains('*') {
            return Err(invalid());
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            wildcard,
        })
    }

    /// Whether a `CONNECT` to `host:port` is allowed by this entry.
    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port.unwrap_or(443) != port {
            return false;
        }
        let host = host.to_ascii_lowercase();
        if self.wildcard {
            host.len() > self.host.len() + 1 && host.ends_with(&format!(".{}", self.host))
        } else {
            host == self.host
        }
    }
}

/// Parses a comma-separated egress allowlist (`host[:port]` entries).
pub fn parse_egress_allowlist(csv: &str) -> Result<Vec<EgressHost>, ProxyError> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(EgressHost::parse)
        .collect()
}

/// Maximum LLM request body the proxy buffers to inspect the `model` field.
/// Deliberate hard cap: LLM contexts can be a few MiB, not tens of MiB.
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Cap on response bytes scanned (best-effort) for provider-reported cost.
/// Only a bounded prefix is scanned; cost reporting is soft/post-hoc.
const MAX_COST_SCAN_BYTES: usize = 512 * 1024;

/// Hard per-grant v1 enforcement caps (request count + concurrency). Body
/// size is capped by `MAX_REQUEST_BODY_BYTES`; USD spend is soft (see the
/// module docs), not a hard cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantLimits {
    pub max_requests: u64,
    pub max_concurrent: u32,
}

impl Default for GrantLimits {
    fn default() -> Self {
        Self {
            max_requests: 512,
            max_concurrent: 8,
        }
    }
}

/// Live per-grant counters shared by every clone of a [`Grant`]. The
/// `cancel` token is cancelled when the owning [`TokenGuard`] drops, which
/// aborts in-flight upstream sends/streams and `CONNECT` tunnels.
#[derive(Debug, Default)]
struct GrantUsage {
    requests: AtomicU64,
    in_flight: AtomicU64,
    reported_cost_micros: AtomicU64,
    cancel: CancellationToken,
}

/// Point-in-time view of a grant's counters (for harness logging/audit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantUsageSnapshot {
    pub requests: u64,
    pub in_flight: u64,
    /// Provider-reported cost only (soft/post-hoc; see module docs).
    pub reported_cost_usd: CostUsd,
}

impl GrantUsage {
    fn snapshot(&self) -> GrantUsageSnapshot {
        GrantUsageSnapshot {
            requests: self.requests.load(Ordering::SeqCst),
            in_flight: self.in_flight.load(Ordering::SeqCst),
            reported_cost_usd: CostUsd::try_from_micros(
                i64::try_from(self.reported_cost_micros.load(Ordering::SeqCst))
                    .unwrap_or(i64::MAX),
            )
            .unwrap_or(CostUsd::ZERO),
        }
    }
}

/// RAII in-flight slot: decrements the grant's concurrency counter on drop,
/// including on cancellation/panic paths.
struct InFlightGuard {
    usage: Arc<GrantUsage>,
}

impl InFlightGuard {
    fn try_acquire(usage: &Arc<GrantUsage>, max_concurrent: u32) -> Option<Self> {
        let current = usage.in_flight.fetch_add(1, Ordering::SeqCst);
        if current >= u64::from(max_concurrent) {
            usage.in_flight.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self {
            usage: Arc::clone(usage),
        })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.usage.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}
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

    /// Whether `(method, rest)` is an allowed upstream route for this
    /// provider. Exact (method, path) allowlist — no prefix joining: the
    /// only parameterized segment is a single validated model id (plus
    /// OpenRouter's slash-carrying discovery ids, GET only). Generation
    /// routes are POST-only, discovery (`models`) routes GET-only; the
    /// model allowlist check happens separately.
    fn route_allowed(self, method: &Method, rest: &str, query: Option<&str>) -> bool {
        let post = method == Method::POST;
        let get = method == Method::GET;
        if !post && !get {
            return false;
        }
        match self {
            Self::Anthropic => {
                (post && (rest == "v1/messages" || rest == "v1/messages/count_tokens"))
                    || Self::is_models_route(rest, "v1/models", get)
            }
            Self::OpenAi => {
                (post
                    && (rest == "v1/responses"
                        || rest == "v1/chat/completions"
                        || rest == "v1/embeddings"))
                    || Self::is_models_route(rest, "v1/models", get)
            }
            Self::OpenRouter => {
                (post
                    && (rest == "api/v1/responses"
                        || rest == "api/v1/chat/completions"
                        || rest == "api/v1/embeddings"))
                    || (get
                        && (rest == "api/v1/images/models"
                            || rest == "api/v1/videos/models"
                            || rest == "api/v1/embeddings/models"
                            || Self::is_openrouter_models_route(rest)))
            }
            Self::Google => Self::google_route(method, rest, query),
        }
    }

    /// `GET <base>` or `GET <base>/<id>` with a single validated id segment.
    fn is_models_route(rest: &str, base: &str, get: bool) -> bool {
        get && (rest == base
            || rest
                .strip_prefix(base)
                .and_then(|tail| tail.strip_prefix('/'))
                .is_some_and(Self::is_id_segment))
    }

    /// OpenRouter model ids contain `/` (`vendor/model`); discovery only.
    fn is_openrouter_models_route(rest: &str) -> bool {
        rest == "api/v1/models"
            || rest
                .strip_prefix("api/v1/models/")
                .is_some_and(|tail| {
                    !tail.is_empty()
                        && tail.split('/').all(Self::is_id_segment)
                })
    }

    /// Google routes carry the model in the path:
    /// `GET v1beta/models[/<id>]`, or
    /// `POST v1beta/models/<id>:<verb>` where streaming requires `alt=sse`.
    fn google_route(method: &Method, rest: &str, query: Option<&str>) -> bool {
        for base in ["v1beta/models", "v1/models"] {
            if rest == base {
                return method == Method::GET;
            }
            let Some(tail) = rest
                .strip_prefix(base)
                .and_then(|t| t.strip_prefix('/'))
            else {
                continue;
            };
            if method == Method::GET {
                return Self::is_id_segment(tail);
            }
            if method != Method::POST {
                return false;
            }
            let Some((id, verb)) = tail.split_once(':') else {
                return false;
            };
            if !Self::is_id_segment(id) {
                return false;
            }
            return match verb {
                "generateContent" | "countTokens" | "embedContent" => true,
                "streamGenerateContent" => query.is_some_and(|q| {
                    q.split('&').any(|pair| pair == "alt=sse")
                }),
                _ => false,
            };
        }
        false
    }

    /// A single path segment usable as a model id: no slashes, dots-only
    /// segments, or characters that could alter routing upstream.
    fn is_id_segment(segment: &str) -> bool {
        !segment.is_empty()
            && segment.len() <= 128
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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

    /// Headers that authenticate (or could authenticate) the sandbox to the
    /// proxy/upstream and must be consumed — never forwarded upstream, so
    /// the ephemeral token (or any sandbox-supplied credential) cannot leak
    /// to the provider or a redirected host.
    fn is_credential_header(name: &str) -> bool {
        matches!(
            name,
            "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "x-goog-api-key"
                | "api-key"
                | "cookie"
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
    /// Endpoints this task may reach via `CONNECT` tunnels (e.g. MCP servers).
    egress_hosts: Vec<EgressHost>,
    limits: GrantLimits,
    usage: Arc<GrantUsage>,
    expires_at: Instant,
    task_label: String,
}

/// RAII revocation handle: dropping it immediately invalidates the token.
pub struct TokenGuard {
    state: Arc<ProxyState>,
    digest: [u8; 32],
    token: String,
    usage: Arc<GrantUsage>,
    socket_task: Option<tokio::task::JoinHandle<()>>,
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

    /// Live counters for this grant (request/concurrency usage and
    /// soft, provider-reported USD cost). Long-term this should feed
    /// `TaskOutcome.cost_usd`; today the harness only logs it.
    #[must_use]
    pub fn usage_snapshot(&self) -> GrantUsageSnapshot {
        self.usage.snapshot()
    }

    /// Serves this grant on a per-task Unix socket at `path` until the guard
    /// is dropped. Connections are implicitly authenticated as this grant
    /// (the socket only exists inside one task's sandbox mount namespace);
    /// provider routes and allowlisted `CONNECT` tunnels are served exactly
    /// as on the shared listener, without needing the token header.
    pub fn serve_task_socket(&mut self, path: &Path) -> Result<(), ProxyError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        }
        let _ = std::fs::remove_file(path);
        let listener =
            tokio::net::UnixListener::bind(path).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        let state = Arc::clone(&self.state);
        let digest = self.digest;
        self.socket_task = Some(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let conn_state = Arc::clone(&state);
                        tokio::spawn(handle_task_connection(conn_state, digest, stream));
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "task proxy socket accept failed");
                        break;
                    }
                }
            }
        }));
        Ok(())
    }
}

/// Serves one bridged sandbox connection (HTTP/1.1, incl. `CONNECT` upgrades).
async fn handle_task_connection(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    stream: tokio::net::UnixStream,
) {
    let io = hyper_util::rt::TokioIo::new(stream);
    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let conn_state = Arc::clone(&state);
        async move {
            let req = req.map(axum::body::Body::new);
            Ok::<Response<Body>, std::convert::Infallible>(
                process_request(conn_state, Some(digest), req).await,
            )
        }
    });
    if let Err(err) = hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %err, "task proxy socket connection closed");
    }
}

impl Drop for TokenGuard {
    fn drop(&mut self) {
        // Revoke + abort in-flight upstream sends, response streams, and
        // CONNECT tunnels on every exit path (normal, cancel, deadline).
        self.usage.cancel.cancel();
        if let Some(task) = &self.socket_task {
            task.abort();
        }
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
    #[error("invalid egress allowlist entry: {0:?}")]
    InvalidEgress(String),
    #[error("failed to bind task proxy socket at {path}: {source}")]
    SocketBind {
        path: PathBuf,
        source: std::io::Error,
    },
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
            // Never follow redirects: a redirected request would carry the
            // injected real provider key to an attacker-chosen host.
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        });
        let router = Router::new()
            .fallback(any(handle_request))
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
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        &self,
        providers: Vec<Provider>,
        allowed_model: Option<String>,
        budget_usd: CostUsd,
        egress_hosts: Vec<EgressHost>,
        limits: GrantLimits,
        ttl: Duration,
        task_label: String,
    ) -> Result<TokenGuard, ProxyError> {
        let mut raw = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut raw))
            .map_err(ProxyError::Random)?;
        let token = format!("factory-proxy.{}", hex::encode(raw));
        let digest = token_digest(&token);
        let usage = Arc::new(GrantUsage::default());
        let grant = Grant {
            providers: providers
                .into_iter()
                .filter(|p| self.providers.contains(p))
                .collect(),
            allowed_model,
            budget_usd,
            egress_hosts,
            limits,
            usage: Arc::clone(&usage),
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
            usage,
            socket_task: None,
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
    for name in ["authorization", "proxy-authorization"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let t = v.strip_prefix("Bearer ").unwrap_or(v).trim();
            if !t.is_empty() {
                return Some(t.to_owned());
            }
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

/// Clones the live grant for `digest` out of the map under a short lock
/// (never held across an `.await`); expired grants are reaped. Digest
/// comparison is constant-time (`subtle`) over the whole map so lookup
/// timing does not reveal a stored digest prefix.
fn lookup_grant(state: &ProxyState, digest: &[u8; 32]) -> Result<Grant, Response<Body>> {
    let Ok(mut grants) = state.grants.lock() else {
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "proxy state poisoned",
        ));
    };
    let found = grants
        .iter()
        .find(|(stored, _)| stored.ct_eq(digest).into())
        .map(|(stored, grant)| (*stored, grant.clone()));
    match found {
        Some((_, g)) if g.expires_at > Instant::now() => Ok(g),
        Some((stored, _)) => {
            grants.remove(&stored);
            Err(error_response(
                StatusCode::UNAUTHORIZED,
                "proxy token expired",
            ))
        }
        None => Err(error_response(
            StatusCode::UNAUTHORIZED,
            "invalid proxy token",
        )),
    }
}

fn authenticate(
    state: &ProxyState,
    preauth: Option<[u8; 32]>,
    headers: &HeaderMap,
) -> Result<Grant, Response<Body>> {
    let digest = match preauth {
        Some(digest) => digest,
        None => {
            let Some(token) = extract_token(headers) else {
                return Err(error_response(
                    StatusCode::UNAUTHORIZED,
                    "missing proxy token",
                ));
            };
            token_digest(&token)
        }
    };
    lookup_grant(state, &digest)
}

/// Handles `CONNECT`: opens a raw TCP tunnel only to the grant's egress
/// allowlist (e.g. MCP server endpoints). Everything else about the sandbox's
/// network is unreachable by construction (isolated net namespace).
async fn handle_connect(
    state: Arc<ProxyState>,
    preauth: Option<[u8; 32]>,
    req: Request<Body>,
) -> Response<Body> {
    let Some(authority) = req.uri().authority().cloned() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT requires an authority");
    };
    let grant = match authenticate(&state, preauth, req.headers()) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let host = authority.host();
    let port = authority.port_u16().unwrap_or(443);
    if !grant.egress_hosts.iter().any(|e| e.matches(host, port)) {
        tracing::warn!(
            task = %grant.task_label,
            egress_host = host,
            egress_port = port,
            "credential proxy refused non-allowlisted CONNECT"
        );
        return error_response(StatusCode::FORBIDDEN, "egress host not allowlisted");
    }
    let mut upstream = match tokio::net::TcpStream::connect((host, port)).await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                task = %grant.task_label,
                egress_host = host,
                error = %err,
                "credential proxy CONNECT upstream failed"
            );
            return error_response(StatusCode::BAD_GATEWAY, "egress connect failed");
        }
    };
    tracing::info!(
        task = %grant.task_label,
        egress_host = host,
        egress_port = port,
        "credential proxy CONNECT tunnel opened"
    );
    let cancel = grant.usage.cancel.clone();
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let mut client = hyper_util::rt::TokioIo::new(upgraded);
                tokio::select! {
                    () = cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "CONNECT upgrade failed");
            }
        }
    });
    Response::new(Body::empty())
}

/// Best-effort extraction of provider-reported USD cost from a response
/// body (soft/post-hoc accounting only). Handles a whole JSON body with
/// `usage.cost` / `usage.total_cost` (OpenRouter style) and SSE/JSONL
/// streams by taking the last such field seen. Returns micro-USD.
fn reported_cost_micros(body: &[u8]) -> u64 {
    if body.is_empty() {
        return 0;
    }
    let text = String::from_utf8_lossy(body);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text.trim())
        && let Some(cost) = value
            .get("usage")
            .and_then(|u| u.get("cost").or_else(|| u.get("total_cost")))
            .and_then(serde_json::Value::as_f64)
    {
        return usd_f64_to_micros(cost);
    }
    let mut last: Option<f64> = None;
    for key in ["\"total_cost\":", "\"cost\":"] {
        let mut rest = text.as_ref();
        while let Some(idx) = rest.find(key) {
            let after = rest[idx + key.len()..].trim_start();
            let digits: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(v) = digits.parse::<f64>() {
                last = Some(v);
            }
            rest = &rest[idx + key.len()..];
        }
    }
    last.map_or(0, usd_f64_to_micros)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn usd_f64_to_micros(usd: f64) -> u64 {
    if usd.is_finite() && usd > 0.0 {
        (usd * 1_000_000.0) as u64
    } else {
        0
    }
}

/// State for the response pump: streams upstream chunks to the sandbox
/// without buffering the body, holding the grant's in-flight slot until
/// the stream ends, aborting promptly on grant cancellation, and scanning
/// a bounded prefix for provider-reported cost (soft accounting).
struct ResponsePump {
    stream: Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    usage: Arc<GrantUsage>,
    _in_flight: InFlightGuard,
    scan: Vec<u8>,
    finished: bool,
}

impl ResponsePump {
    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let micros = reported_cost_micros(&self.scan);
        if micros > 0 {
            self.usage
                .reported_cost_micros
                .fetch_add(micros, Ordering::SeqCst);
        }
    }
}

fn pump_body(upstream: reqwest::Response, usage: Arc<GrantUsage>, in_flight: InFlightGuard) -> Body {
    let initial = ResponsePump {
        stream: Box::pin(upstream.bytes_stream()),
        usage,
        _in_flight: in_flight,
        scan: Vec::new(),
        finished: false,
    };
    let stream = futures_util::stream::unfold(initial, |mut pump| async move {
        if pump.finished {
            return None;
        }
        tokio::select! {
            () = pump.usage.cancel.cancelled() => {
                pump.finish();
                None
            }
            item = pump.stream.next() => match item {
                Some(Ok(chunk)) => {
                    if pump.scan.len() < MAX_COST_SCAN_BYTES {
                        let take = (MAX_COST_SCAN_BYTES - pump.scan.len()).min(chunk.len());
                        if let Some(slice) = chunk.get(..take) {
                            pump.scan.extend_from_slice(slice);
                        }
                    }
                    Some((Ok(chunk), pump))
                }
                Some(Err(err)) => {
                    pump.finish();
                    Some((Err(err), pump))
                }
                None => {
                    pump.finish();
                    None
                }
            },
        }
    });
    Body::from_stream(stream)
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
    process_request(state, None, req).await
}

/// Shared request path for the loopback listener (token-authenticated) and
/// per-task Unix sockets (`preauth` = the socket's grant digest).
async fn process_request(
    state: Arc<ProxyState>,
    preauth: Option<[u8; 32]>,
    req: Request<Body>,
) -> Response<Body> {
    if req.method() == Method::CONNECT {
        return handle_connect(state, preauth, req).await;
    }
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    // Reject encoded or traversal path tricks outright (`%2f`, `%2e`, `..`,
    // backslashes): routes are matched exactly below, never joined blindly.
    if path.contains('%') || path.contains('\\') {
        return error_response(StatusCode::NOT_FOUND, "route not allowed");
    }
    let mut segments = path.splitn(3, '/');
    let _ = segments.next();
    let Some(provider) = segments.next().and_then(Provider::from_segment) else {
        return error_response(StatusCode::NOT_FOUND, "unknown provider");
    };
    let rest = segments.next().unwrap_or("").to_owned();
    if rest.split('/').any(|seg| seg == ".." || seg == ".")
        || !provider.route_allowed(&parts.method, &rest, parts.uri.query())
    {
        return error_response(StatusCode::NOT_FOUND, "route not allowed");
    }
    let Some(config) = state.configs.get(&provider) else {
        return error_response(StatusCode::NOT_FOUND, "provider not configured");
    };

    // Authenticate + authorize the ephemeral token (or the task socket's
    // implicit grant). The grant is cloned out under a short std Mutex; the
    // guard is never held across an await.
    let grant = match authenticate(&state, preauth, &parts.headers) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    if !grant.providers.contains(&provider) {
        return error_response(StatusCode::FORBIDDEN, "provider not allowed for this task");
    }

    // Hard v1 caps: request count + concurrency (body size is enforced by
    // the bounded read below). USD budget here is soft/post-hoc: it only
    // reflects provider-reported cost observed so far (see module docs).
    if grant.budget_usd > CostUsd::ZERO
        && grant.usage.snapshot().reported_cost_usd > grant.budget_usd
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "run budget exceeded (provider-reported cost)",
        );
    }
    let request_no = grant.usage.requests.fetch_add(1, Ordering::SeqCst) + 1;
    if request_no > grant.limits.max_requests {
        tracing::warn!(
            task = %grant.task_label,
            requests = request_no,
            "credential proxy refused request over grant request-count cap"
        );
        return error_response(StatusCode::TOO_MANY_REQUESTS, "request limit exceeded for this task");
    }
    let Some(in_flight) = InFlightGuard::try_acquire(&grant.usage, grant.limits.max_concurrent)
    else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent requests for this task",
        );
    };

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
    // In-flight cancellation: dropping the TokenGuard (task end, cancel, or
    // deadline) aborts the upstream send immediately.
    let send = state
        .client
        .request(method, url)
        .headers(upstream_headers)
        .body(body_bytes)
        .send();
    let upstream = tokio::select! {
        () = grant.usage.cancel.cancelled() => {
            return error_response(
                StatusCode::from_u16(499).unwrap_or(StatusCode::BAD_GATEWAY),
                "request cancelled",
            );
        }
        sent = send => match sent {
            Ok(r) => r,
            Err(err) => {
                // Sanitized: never echo upstream URLs/headers (which could
                // carry credentials or internal endpoints) to the sandbox.
                tracing::warn!(
                    provider = provider.segment(),
                    task = %grant.task_label,
                    is_timeout = err.is_timeout(),
                    is_connect = err.is_connect(),
                    "credential proxy upstream request failed"
                );
                return error_response(StatusCode::BAD_GATEWAY, "upstream request failed");
            }
        },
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
        .body(pump_body(upstream, Arc::clone(&grant.usage), in_flight))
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
                Vec::new(),
                GrantLimits::default(),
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
                Vec::new(),
                GrantLimits::default(),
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
    fn egress_allowlist_parses_and_matches() {
        let entries = parse_egress_allowlist("mcp.example.com, *.mcp.internal:8443, api.other.dev")
            .expect("allowlist parses");
        assert_eq!(entries.len(), 3);
        assert!(entries[0].matches("mcp.example.com", 443));
        assert!(!entries[0].matches("mcp.example.com", 8443));
        assert!(entries[1].matches("a.mcp.internal", 8443));
        assert!(!entries[1].matches("mcp.internal", 8443));
        assert!(!entries[1].matches("a.mcp.internal", 443));
        assert!(EgressHost::parse("https://mcp.example.com").is_err());
        assert!(EgressHost::parse("mcp.example.com:notaport").is_err());
        assert!(EgressHost::parse("").is_err());
    }

    #[tokio::test]
    async fn connect_tunnel_only_to_allowlisted_egress() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Fake egress endpoint: after the tunnel opens, answer one request.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("egress listener");
        let egress_port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi")
                .await
                .expect("write");
        });

        let upstream = MockServer::start().await;
        let (proxy, _guard) = start_proxy(&upstream).await;
        let mut guard = proxy
            .mint(
                Vec::new(),
                None,
                CostUsd::ZERO,
                vec![
                    EgressHost::parse(&format!("127.0.0.1:{egress_port}"))
                        .expect("egress entry"),
                ],
                GrantLimits::default(),
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint egress grant");
        let proxy_addr = proxy.base_url().trim_start_matches("http://").to_owned();

        // Denied host: refused before any upstream connection.
        let mut denied = tokio::net::TcpStream::connect(&proxy_addr)
            .await
            .expect("connect proxy");
        denied
            .write_all(
                format!(
                    "CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\nauthorization: Bearer {}\r\n\r\n",
                    guard.token()
                )
                .as_bytes(),
            )
            .await
            .expect("write connect");
        let mut buf = Vec::new();
        denied.read_buf(&mut buf).await.expect("read");
        let denied_text = String::from_utf8_lossy(&buf);
        assert!(denied_text.contains("403"), "denied response: {denied_text}");

        // Allowlisted host: tunnel opens and bytes flow through.
        let mut tunnel = tokio::net::TcpStream::connect(&proxy_addr)
            .await
            .expect("connect proxy");
        tunnel
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{egress_port} HTTP/1.1\r\nhost: 127.0.0.1:{egress_port}\r\nauthorization: Bearer {}\r\n\r\n",
                    guard.token()
                )
                .as_bytes(),
            )
            .await
            .expect("write connect");
        tunnel
            .write_all(b"GET / HTTP/1.1\r\nhost: egress\r\n\r\n")
            .await
            .expect("write through tunnel");
        let mut out = Vec::new();
        tunnel.read_to_end(&mut out).await.expect("read tunnel");
        let out_text = String::from_utf8_lossy(&out);
        assert!(out_text.contains("200"), "tunnel response: {out_text}");
        assert!(out_text.ends_with("hi"), "tunnel body: {out_text}");
        drop(guard);
    }

    #[tokio::test]
    async fn task_socket_serves_preauthenticated_provider_route() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .and(header("authorization", format!("Bearer {REAL_KEY}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "resp_sock", "usage": { "total_tokens": 1 } }),
            ))
            .mount(&upstream)
            .await;
        let (_proxy, mut guard) = start_proxy(&upstream).await;
        let dir = tempfile::tempdir().expect("socket dir");
        let socket_path = dir.path().join("proxy.sock");
        guard.serve_task_socket(&socket_path).expect("serve socket");

        // No token header at all: the socket itself authenticates the grant.
        let mut stream = tokio::net::UnixStream::connect(&socket_path)
            .await
            .expect("connect task socket");
        let body = chat_body("gpt-5.2");
        stream
            .write_all(
                format!(
                    "POST /openai/v1/responses HTTP/1.1\r\nhost: proxy\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .expect("write request");
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.expect("read response");
        let out_text = String::from_utf8_lossy(&out);
        assert!(out_text.contains("200"), "socket response: {out_text}");
        assert!(out_text.contains("resp_sock"), "socket body: {out_text}");
        drop(guard);
    }

    #[tokio::test]
    async fn rejects_traversal_encoded_and_wrong_method_routes() {
        let upstream = MockServer::start().await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let client = reqwest::Client::new();
        let auth = format!("Bearer {}", guard.token());
        for (method, url) in [
            ("POST", format!("{}/openai/v1/files", proxy.base_url())),
            ("POST", format!("{}/openai/v1/chat%2fcompletions", proxy.base_url())),
            ("POST", format!("{}/openai/../v1/responses", proxy.base_url())),
            ("GET", format!("{}/openai/v1/responses", proxy.base_url())),
            ("POST", format!("{}/openai/v1/models", proxy.base_url())),
            ("POST", format!("{}/openai/v1/organization/usage", proxy.base_url())),
        ] {
            let resp = client
                .request(reqwest::Method::from_bytes(method.as_bytes()).expect("method"), url)
                .header("authorization", &auth)
                .body(chat_body("gpt-5.2"))
                .send()
                .await
                .expect("request");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} route must be refused");
        }
    }

    #[test]
    fn google_route_validates_model_segment_and_sse_alt() {
        let post = Method::POST;
        let good = "v1beta/models/gemini-2.5-flash:generateContent";
        assert!(Provider::Google.route_allowed(&post, good, None));
        assert!(Provider::Google.route_allowed(
            &post,
            "v1beta/models/gemini-2.5-flash:streamGenerateContent",
            Some("alt=sse")
        ));
        assert!(!Provider::Google.route_allowed(
            &post,
            "v1beta/models/gemini-2.5-flash:streamGenerateContent",
            None
        ));
        assert!(!Provider::Google.route_allowed(
            &post,
            "v1beta/models/gemini%2f..:generateContent",
            None
        ));
        assert!(!Provider::Google.route_allowed(
            &post,
            "v1beta/models/gemini-2.5-flash:delete",
            None
        ));
        assert!(Provider::Google.route_allowed(&Method::GET, "v1beta/models", None));
    }

    #[tokio::test]
    async fn request_count_cap_refuses_over_limit() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "r", "usage": { "total_tokens": 1 } }),
            ))
            .mount(&upstream)
            .await;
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
                Vec::new(),
                GrantLimits { max_requests: 1, max_concurrent: 8 },
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint");
        let client = reqwest::Client::new();
        let url = format!("{}/openai/v1/responses", proxy.base_url());
        let auth = format!("Bearer {}", guard.token());
        let first = client.post(&url).header("authorization", &auth).body(chat_body("gpt-5.2")).send().await.expect("first");
        assert_eq!(first.status(), StatusCode::OK);
        let _ = first.text().await;
        let second = client.post(&url).header("authorization", &auth).body(chat_body("gpt-5.2")).send().await.expect("second");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(guard.usage_snapshot().requests, 2);
    }

    #[tokio::test]
    async fn concurrency_cap_refuses_parallel_overflow() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "id": "r" }))
                    .set_delay(Duration::from_millis(400)),
            )
            .mount(&upstream)
            .await;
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
                Vec::new(),
                GrantLimits { max_requests: 16, max_concurrent: 1 },
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint");
        let token = guard.token().to_owned();
        let base = proxy.base_url();
        let fire = |n: u8| {
            let token = token.clone();
            let base = base.clone();
            tokio::spawn(async move {
                // Stagger slightly so both are in flight together.
                tokio::time::sleep(Duration::from_millis(u64::from(n) * 10)).await;
                reqwest::Client::new()
                    .post(format!("{base}/openai/v1/responses"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(chat_body("gpt-5.2"))
                    .send()
                    .await
                    .expect("request")
                    .status()
            })
        };
        let (a, b) = tokio::join!(fire(0), fire(1));
        let statuses = [a.expect("task a"), b.expect("task b")];
        assert!(statuses.contains(&StatusCode::OK), "one succeeds: {statuses:?}");
        assert!(
            statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
            "one is capped: {statuses:?}"
        );
        drop(guard);
        drop(proxy);
    }

    #[tokio::test]
    async fn soft_budget_blocks_after_provider_reported_cost_exceeds() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "r", "usage": { "cost": 6.0 } }),
            ))
            .mount(&upstream)
            .await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let client = reqwest::Client::new();
        let url = format!("{}/openai/v1/responses", proxy.base_url());
        let auth = format!("Bearer {}", guard.token());
        let first = client.post(&url).header("authorization", &auth).body(chat_body("gpt-5.2")).send().await.expect("first");
        assert_eq!(first.status(), StatusCode::OK);
        let _ = first.text().await.expect("drain body so cost is recorded");
        // Soft/post-hoc: the $6 reported cost vs the $5 grant budget only
        // blocks *subsequent* requests.
        assert_eq!(guard.usage_snapshot().reported_cost_usd, CostUsd::from_usd_whole(6));
        let second = client.post(&url).header("authorization", &auth).body(chat_body("gpt-5.2")).send().await.expect("second");
        assert_eq!(second.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn redirects_are_not_followed_with_real_key() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", "http://127.0.0.1:9/steal")
                    .set_body_string("redirect"),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let token = guard.token().to_owned();
        let resp = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client")
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", format!("Bearer {token}"))
            .header("cookie", "session=secret")
            .header("proxy-authorization", "Bearer sandbox-secret")
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        // Upstream must see only the injected real key: no cookie, no
        // proxy-authorization, and never the ephemeral token.
        let received = upstream
            .received_requests()
            .await
            .expect("wiremock records requests");
        let upstream_req = received.first().expect("one upstream request");
        assert!(upstream_req.headers.get("cookie").is_none(), "cookie must be stripped");
        assert!(
            upstream_req.headers.get("proxy-authorization").is_none(),
            "proxy-authorization must be stripped"
        );
        let auth = upstream_req
            .headers
            .get("authorization")
            .expect("authorization injected")
            .to_str()
            .expect("auth utf8");
        assert_eq!(auth, format!("Bearer {REAL_KEY}"));
        assert!(!auth.contains(&token), "ephemeral token must not leak upstream");
    }

    #[tokio::test]
    async fn dropping_guard_cancels_in_flight_request() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "id": "slow" }))
                    .set_delay(Duration::from_millis(600)),
            )
            .mount(&upstream)
            .await;
        let (proxy, guard) = start_proxy(&upstream).await;
        let token = guard.token().to_owned();
        let base = proxy.base_url();
        let pending = tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{base}/openai/v1/responses"))
                .header("authorization", format!("Bearer {token}"))
                .body(chat_body("gpt-5.2"))
                .send()
                .await
                .expect("request")
                .status()
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(guard);
        let status = pending.await.expect("pending task");
        assert_ne!(status, StatusCode::OK, "in-flight request must be cancelled on guard drop");
    }

    #[test]
    fn reported_cost_parses_json_and_sse() {
        assert_eq!(
            reported_cost_micros(br#"{"usage":{"cost": 1.25}}"#),
            1_250_000
        );
        let sse = b"data: {\"usage\":{\"cost\":0.5}}\n\ndata: {\"usage\":{\"cost\":0.75}}\n";
        assert_eq!(reported_cost_micros(sse), 750_000);
        assert_eq!(reported_cost_micros(b"no cost here"), 0);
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
