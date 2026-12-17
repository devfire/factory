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
//! budget the harness passes it (kept as a cooperative soft stop so normal
//! runs wrap up gracefully), and each grant carries hard v1 caps on
//! request count, concurrent in-flight requests, and buffered request-body
//! size.
//!
//! The proxy is the **source of truth for task cost**: it extracts token
//! usage from streamed and non-streamed responses (provider SSE dialects
//! included, without buffering bodies), prices it against the built-in
//! pricing table below, and prefers provider-reported USD (`usage.cost`,
//! e.g. OpenRouter) where present. The harness reconciles this against
//! `omp`'s self-reported stdout cost — a compromised agent can spoof the
//! latter, so it may only ever *raise* the recorded cost, never lower it
//! below the proxy's known floor (see `bwrap`). Models missing from the
//! pricing table are a documented temporary gap: their cost falls back to
//! `omp`'s report until priced. Admission-time budget refusal stays
//! soft/post-hoc: it uses known spend observed from *completed* responses.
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    /// Best known USD spend in micro-USD: provider-reported cost where the
    /// provider returns it, else priced from token usage (see
    /// `PRICING_TABLE`). This is the floor the harness trusts for
    /// `TaskOutcome.cost_usd`.
    known_cost_micros: AtomicU64,
    /// A response carried token usage that could be neither provider-priced
    /// nor table-priced (unpriced model): known cost is then partial.
    cost_unknown: AtomicBool,
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    cache_read_tokens: AtomicU64,
    cache_write_tokens: AtomicU64,
    reasoning_tokens: AtomicU64,
    cancel: CancellationToken,
}

/// Token usage summed across a grant's responses, all provider dialects
/// normalized: `input`/`output` are the provider's headline counts (for
/// OpenAI/Google, `input` includes the cached subset in
/// `cache_read_tokens`; for Anthropic it excludes cache tokens, which are
/// reported separately). `reasoning_tokens` is informational: Anthropic and
/// OpenAI already include it in `output_tokens`, Google reports it apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
}

/// Point-in-time view of a grant's counters (harness cost reconciliation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantUsageSnapshot {
    pub requests: u64,
    pub in_flight: u64,
    /// Provider-reported cost only (soft/post-hoc; see module docs).
    pub reported_cost_usd: CostUsd,
    /// Provider-reported or table-priced spend summed over completed
    /// responses. Always a floor on true spend, never an overestimate.
    pub known_cost_usd: CostUsd,
    /// Summed token usage across completed responses.
    pub tokens: TokenUsage,
    /// True when `known_cost_usd` covers every usage-bearing response (no
    /// unpriced model was seen), so it may override `omp`'s self-report.
    pub cost_authoritative: bool,
}

impl GrantUsageSnapshot {
    /// Proxy-computed cost when it is known to cover the whole grant.
    #[must_use]
    pub fn authoritative_cost_usd(&self) -> Option<CostUsd> {
        (self.cost_authoritative && self.known_cost_usd > CostUsd::ZERO)
            .then_some(self.known_cost_usd)
    }
}

impl GrantUsage {
    fn snapshot(&self) -> GrantUsageSnapshot {
        let micros = |v: u64| {
            CostUsd::try_from_micros(i64::try_from(v).unwrap_or(i64::MAX))
                .unwrap_or(CostUsd::ZERO)
        };
        let known = self.known_cost_micros.load(Ordering::SeqCst);
        GrantUsageSnapshot {
            requests: self.requests.load(Ordering::SeqCst),
            in_flight: self.in_flight.load(Ordering::SeqCst),
            reported_cost_usd: micros(self.reported_cost_micros.load(Ordering::SeqCst)),
            known_cost_usd: micros(known),
            tokens: TokenUsage {
                input_tokens: self.input_tokens.load(Ordering::SeqCst),
                output_tokens: self.output_tokens.load(Ordering::SeqCst),
                cache_read_tokens: self.cache_read_tokens.load(Ordering::SeqCst),
                cache_write_tokens: self.cache_write_tokens.load(Ordering::SeqCst),
                reasoning_tokens: self.reasoning_tokens.load(Ordering::SeqCst),
            },
            cost_authoritative: !self.cost_unknown.load(Ordering::SeqCst),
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

    /// Live counters for this grant (requests, token usage, proxy-known
    /// USD cost). The harness reconciles this into `TaskOutcome.cost_usd`
    /// via [`reconcile_task_cost`].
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

/// Per-model pricing in micro-USD per million tokens. Cache-write rates
/// follow each provider's convention (Anthropic 5-minute cache writes bill
/// at 1.25x input; OpenAI/Google cache writes bill at the input rate).
#[derive(Debug, Clone, Copy)]
struct ModelPricing {
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
}

const fn price(input: u64, output: u64, cache_read: u64, cache_write: u64) -> ModelPricing {
    ModelPricing {
        input,
        output,
        cache_read,
        cache_write,
    }
}

/// List-price table used to price token usage the provider did not already
/// price itself (only OpenRouter reports USD). **Drifts**: providers change
/// prices and add models — review against provider pricing pages when
/// adding models; unpriced models fall back to `omp`'s self-reported cost
/// (documented gap, flagged via `GrantUsageSnapshot::cost_authoritative`).
/// Keys match the id after any provider prefix (`anthropic/claude-…`,
/// `models/gemini-…` are normalized before lookup).
const PRICING_TABLE: &[(&str, ModelPricing)] = &[
    // Anthropic (USD/MTok: $3/$15 Sonnet, $5/$25 Opus, $1/$5 Haiku).
    ("claude-sonnet-4-5", price(3_000_000, 15_000_000, 300_000, 3_750_000)),
    ("claude-sonnet-4.5", price(3_000_000, 15_000_000, 300_000, 3_750_000)),
    ("claude-opus-4-5", price(5_000_000, 25_000_000, 500_000, 6_250_000)),
    ("claude-opus-4.5", price(5_000_000, 25_000_000, 500_000, 6_250_000)),
    ("claude-haiku-4-5", price(1_000_000, 5_000_000, 100_000, 1_250_000)),
    ("claude-haiku-4.5", price(1_000_000, 5_000_000, 100_000, 1_250_000)),
    // OpenAI ($1.75/$14 GPT-5.2, $0.25/$2 mini, $2.50/$10 4o, $0.15/$0.60 4o-mini).
    ("gpt-5.2", price(1_750_000, 14_000_000, 175_000, 1_750_000)),
    ("gpt-5-mini", price(250_000, 2_000_000, 25_000, 250_000)),
    ("gpt-4o", price(2_500_000, 10_000_000, 1_250_000, 2_500_000)),
    ("gpt-4o-mini", price(150_000, 600_000, 75_000, 150_000)),
    // Google ($0.30/$2.50 Flash, $1.25/$10 Pro, $0.10/$0.40 2.0 Flash).
    ("gemini-2.5-flash", price(300_000, 2_500_000, 30_000, 300_000)),
    ("gemini-2.5-pro", price(1_250_000, 10_000_000, 125_000, 1_250_000)),
    ("gemini-2.0-flash", price(100_000, 400_000, 25_000, 100_000)),
];

/// Table pricing for a request model id, tolerating provider prefixes
/// (`openrouter/anthropic/claude-sonnet-4.5`, `models/gemini-2.5-flash`).
fn pricing_for(model: &str) -> Option<ModelPricing> {
    let normalized = model
        .trim()
        .trim_start_matches("models/")
        .to_ascii_lowercase();
    PRICING_TABLE.iter().find_map(|(id, pricing)| {
        (normalized == *id || normalized.ends_with(&format!("/{id}"))).then_some(*pricing)
    })
}

/// Prices one response's token usage in micro-USD, honouring each
/// provider's cache accounting: Anthropic reports uncached input apart
/// from cache tokens; OpenAI/Google input counts include the cached
/// subset, and Google bills thought tokens as output on top of candidates.
fn price_usage_micros(provider: Provider, pricing: ModelPricing, usage: &TokenUsage) -> u64 {
    let bill = |tokens: u64, per_mtok_micros: u64| -> u64 {
        u64::try_from(u128::from(tokens) * u128::from(per_mtok_micros) / 1_000_000)
            .unwrap_or(u64::MAX)
    };
    let (uncached_input, billable_output) = match provider {
        Provider::Anthropic => (usage.input_tokens, usage.output_tokens),
        Provider::OpenAi | Provider::OpenRouter => (
            usage.input_tokens.saturating_sub(usage.cache_read_tokens),
            usage.output_tokens,
        ),
        Provider::Google => (
            usage.input_tokens.saturating_sub(usage.cache_read_tokens),
            usage.output_tokens.saturating_add(usage.reasoning_tokens),
        ),
    };
    bill(uncached_input, pricing.input)
        .saturating_add(bill(usage.cache_read_tokens, pricing.cache_read))
        .saturating_add(bill(usage.cache_write_tokens, pricing.cache_write))
        .saturating_add(bill(billable_output, pricing.output))
}

/// Token usage + provider-reported cost extracted from one response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ResponseUsage {
    tokens: TokenUsage,
    reported_cost_micros: u64,
    has_usage: bool,
}

impl ResponseUsage {
    /// Merges a later sighting: SSE usage reports are cumulative/final, so
    /// per-field max (not sum) avoids double-counting streamed chunks.
    fn merge(&mut self, other: &Self) {
        self.tokens.input_tokens = self.tokens.input_tokens.max(other.tokens.input_tokens);
        self.tokens.output_tokens = self.tokens.output_tokens.max(other.tokens.output_tokens);
        self.tokens.cache_read_tokens =
            self.tokens.cache_read_tokens.max(other.tokens.cache_read_tokens);
        self.tokens.cache_write_tokens =
            self.tokens.cache_write_tokens.max(other.tokens.cache_write_tokens);
        self.tokens.reasoning_tokens =
            self.tokens.reasoning_tokens.max(other.tokens.reasoning_tokens);
        self.reported_cost_micros = self.reported_cost_micros.max(other.reported_cost_micros);
        self.has_usage |= other.has_usage;
    }
}

fn json_u64(value: Option<&serde_json::Value>) -> u64 {
    value.and_then(serde_json::Value::as_u64).unwrap_or(0)
}

/// Extracts normalized usage from one JSON payload in any provider
/// dialect: Anthropic `usage` (`message.usage` in `message_start`),
/// OpenAI/OpenRouter `usage` (incl. `*_tokens_details`), Google
/// `usageMetadata`, plus provider-reported `usage.cost`.
fn usage_from_json(value: &serde_json::Value) -> ResponseUsage {
    if let Some(meta) = value.get("usageMetadata") {
        return ResponseUsage {
            tokens: TokenUsage {
                input_tokens: json_u64(meta.get("promptTokenCount")),
                output_tokens: json_u64(meta.get("candidatesTokenCount")),
                cache_read_tokens: json_u64(meta.get("cachedContentTokenCount")),
                cache_write_tokens: 0,
                reasoning_tokens: json_u64(meta.get("thoughtsTokenCount")),
            },
            reported_cost_micros: 0,
            has_usage: true,
        };
    }
    let Some(usage) = value
        .get("usage")
        .or_else(|| value.get("message").and_then(|m| m.get("usage")))
    else {
        return ResponseUsage::default();
    };
    let detail = |key: &str| usage.get(key);
    ResponseUsage {
        tokens: TokenUsage {
            input_tokens: json_u64(
                usage.get("input_tokens").or_else(|| usage.get("prompt_tokens")),
            ),
            output_tokens: json_u64(
                usage
                    .get("output_tokens")
                    .or_else(|| usage.get("completion_tokens")),
            ),
            cache_read_tokens: json_u64(usage.get("cache_read_input_tokens")).max(
                json_u64(
                    detail("prompt_tokens_details")
                        .or_else(|| detail("input_tokens_details"))
                        .and_then(|d| d.get("cached_tokens")),
                ),
            ),
            cache_write_tokens: json_u64(usage.get("cache_creation_input_tokens")),
            reasoning_tokens: json_u64(
                detail("completion_tokens_details")
                    .or_else(|| detail("output_tokens_details"))
                    .and_then(|d| d.get("reasoning_tokens")),
            ),
        },
        reported_cost_micros: usage
            .get("cost")
            .or_else(|| usage.get("total_cost"))
            .and_then(serde_json::Value::as_f64)
            .map_or(0, usd_f64_to_micros),
        has_usage: true,
    }
}

/// Extracts usage from a whole response body: a single JSON document, or
/// an SSE stream whose final chunks carry cumulative usage. Parsing is
/// per-chunk and read-only; streaming itself is untouched.
fn extract_response_usage(body: &[u8]) -> ResponseUsage {
    if body.is_empty() {
        return ResponseUsage::default();
    }
    let text = String::from_utf8_lossy(body);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text.trim()) {
        let usage = usage_from_json(&value);
        if usage.has_usage {
            return usage;
        }
    }
    let mut merged = ResponseUsage::default();
    for line in text.lines() {
        let Some(data) = line.trim().strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(data) {
            merged.merge(&usage_from_json(&value));
        }
    }
    merged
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
/// the stream ends, aborting promptly on grant cancellation, and retaining
/// a bounded scan *tail* (final SSE usage chunks live at the end) to price
/// the response once it completes.
struct ResponsePump {
    stream: Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    usage: Arc<GrantUsage>,
    provider: Provider,
    model: Option<String>,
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
        let response = extract_response_usage(&self.scan);
        if !response.has_usage {
            return;
        }
        self.usage
            .input_tokens
            .fetch_add(response.tokens.input_tokens, Ordering::SeqCst);
        self.usage
            .output_tokens
            .fetch_add(response.tokens.output_tokens, Ordering::SeqCst);
        self.usage
            .cache_read_tokens
            .fetch_add(response.tokens.cache_read_tokens, Ordering::SeqCst);
        self.usage
            .cache_write_tokens
            .fetch_add(response.tokens.cache_write_tokens, Ordering::SeqCst);
        self.usage
            .reasoning_tokens
            .fetch_add(response.tokens.reasoning_tokens, Ordering::SeqCst);
        if response.reported_cost_micros > 0 {
            self.usage
                .reported_cost_micros
                .fetch_add(response.reported_cost_micros, Ordering::SeqCst);
        }
        // Provider-reported USD wins; otherwise price from the table.
        // Usage that can be priced neither way marks the grant's known
        // cost as partial (non-authoritative) rather than silently zero.
        let known = if response.reported_cost_micros > 0 {
            response.reported_cost_micros
        } else if let Some(pricing) = self.model.as_deref().and_then(pricing_for) {
            price_usage_micros(self.provider, pricing, &response.tokens)
        } else {
            0
        };
        if known > 0 {
            self.usage
                .known_cost_micros
                .fetch_add(known, Ordering::SeqCst);
        } else {
            self.usage
                .cost_unknown
                .store(true, Ordering::SeqCst);
        }
    }
}

fn pump_body(
    upstream: reqwest::Response,
    usage: Arc<GrantUsage>,
    provider: Provider,
    model: Option<String>,
    in_flight: InFlightGuard,
) -> Body {
    let initial = ResponsePump {
        stream: Box::pin(upstream.bytes_stream()),
        usage,
        provider,
        model,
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
                    // Retain a rolling tail: usage is reported in final
                    // chunks, however long the stream runs.
                    pump.scan.extend_from_slice(&chunk);
                    if pump.scan.len() > MAX_COST_SCAN_BYTES {
                        let drain = pump.scan.len() - MAX_COST_SCAN_BYTES;
                        pump.scan.drain(..drain);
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
    // reflects proxy-known cost observed from completed responses so far.
    if grant.budget_usd > CostUsd::ZERO
        && grant.usage.snapshot().known_cost_usd > grant.budget_usd
    {
        return error_response(StatusCode::FORBIDDEN, "run budget exceeded (proxy-known cost)");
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
    // The request model is also what the response pump prices usage by.
    let request_model = provider.request_model(&rest, body_json.as_ref());
    if let Some(model) = &request_model
        && let Some(allowed) = &grant.allowed_model
        && model != allowed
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
        .body(pump_body(
            upstream,
            Arc::clone(&grant.usage),
            provider,
            request_model,
            in_flight,
        ))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "failed to build response"))
}

/// Reconciles the proxy's tracked cost with `omp`'s self-reported cost
/// into the task's recorded `cost_usd`. The proxy is the source of truth:
/// whenever it knows any spend (provider-reported or table-priced), the
/// result is at least that floor — `omp`'s figure (spoofable by a
/// compromised agent's stdout) may only raise it, never lower it. When the
/// proxy knows nothing (unpriced model, or no response carried usage),
/// `omp`'s report is used as-is: the documented temporary gap for
/// unpriced direct-provider models.
#[must_use]
pub fn reconcile_task_cost(
    snapshot: &GrantUsageSnapshot,
    omp_reported: Option<CostUsd>,
) -> Option<CostUsd> {
    if snapshot.known_cost_usd > CostUsd::ZERO {
        Some(snapshot.known_cost_usd.max(omp_reported.unwrap_or(CostUsd::ZERO)))
    } else {
        omp_reported
    }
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
        let guard = proxy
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

    #[tokio::test]
    async fn priced_tokens_become_authoritative_known_cost() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "event: message_start\n\
                 data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0,\"output_tokens\":1}}}\n\
                 \n\
                 event: message_delta\n\
                 data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":100}}\n\
                 \n",
            ))
            .mount(&upstream)
            .await;
        let config = ProviderConfig {
            provider: Provider::Anthropic,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
        };
        let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("proxy starts");
        let guard = proxy
            .mint(
                vec![Provider::Anthropic],
                Some("claude-sonnet-4-5".to_owned()),
                CostUsd::from_usd_whole(5),
                Vec::new(),
                GrantLimits::default(),
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint");
        let resp = reqwest::Client::new()
            .post(format!("{}/anthropic/v1/messages", proxy.base_url()))
            .header("authorization", format!("Bearer {}", guard.token()))
            .body(r#"{"model":"claude-sonnet-4-5","max_tokens":10,"messages":[]}"#)
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.text().await.expect("drain stream");
        let snap = guard.usage_snapshot();
        assert_eq!(snap.tokens.input_tokens, 1000);
        assert_eq!(snap.tokens.output_tokens, 100);
        // 1000 in @ $3/MTok + 100 out @ $15/MTok = $0.0045.
        assert_eq!(snap.known_cost_usd, CostUsd::try_from_micros(4_500).expect("cost"));
        assert_eq!(snap.authoritative_cost_usd(), Some(snap.known_cost_usd));
        assert_eq!(snap.reported_cost_usd, CostUsd::ZERO);
    }

    #[tokio::test]
    async fn unpriced_model_marks_cost_non_authoritative() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/responses"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "r", "usage": { "input_tokens": 10, "output_tokens": 5 } }),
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
                Some("unpriced-model-9000".to_owned()),
                CostUsd::from_usd_whole(5),
                Vec::new(),
                GrantLimits::default(),
                Duration::from_secs(60),
                "run/task".to_owned(),
            )
            .expect("mint");
        let resp = reqwest::Client::new()
            .post(format!("{}/openai/v1/responses", proxy.base_url()))
            .header("authorization", format!("Bearer {}", guard.token()))
            .body(r#"{"model":"unpriced-model-9000"}"#)
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.text().await.expect("drain");
        let snap = guard.usage_snapshot();
        assert_eq!(snap.tokens.input_tokens, 10);
        assert_eq!(snap.known_cost_usd, CostUsd::ZERO);
        assert!(!snap.cost_authoritative);
        assert_eq!(snap.authoritative_cost_usd(), None);
    }

    #[test]
    fn usage_extraction_covers_provider_dialects() {
        // OpenRouter JSON: provider-reported cost + OpenAI token details.
        let or = extract_response_usage(
            br#"{"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150,"cost":0.0123,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens_details":{"reasoning_tokens":20}}}"#,
        );
        assert_eq!(or.tokens.input_tokens, 100);
        assert_eq!(or.tokens.output_tokens, 50);
        assert_eq!(or.tokens.cache_read_tokens, 40);
        assert_eq!(or.tokens.reasoning_tokens, 20);
        assert_eq!(or.reported_cost_micros, 12_300);

        // Anthropic SSE: input/cache from message_start, final cumulative
        // output from message_delta (max-merge, never summed).
        let anthropic = extract_response_usage(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":900,\"output_tokens\":1}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n",
        );
        assert_eq!(anthropic.tokens.input_tokens, 10);
        assert_eq!(anthropic.tokens.cache_write_tokens, 100);
        assert_eq!(anthropic.tokens.cache_read_tokens, 900);
        assert_eq!(anthropic.tokens.output_tokens, 42);

        // Google JSON: usageMetadata with thoughts apart from candidates.
        let google = extract_response_usage(
            br#"{"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":200,"cachedContentTokenCount":300,"thoughtsTokenCount":50,"totalTokenCount":1250}}"#,
        );
        assert_eq!(google.tokens.input_tokens, 1000);
        assert_eq!(google.tokens.output_tokens, 200);
        assert_eq!(google.tokens.cache_read_tokens, 300);
        assert_eq!(google.tokens.reasoning_tokens, 50);

        assert!(!extract_response_usage(b"no usage here").has_usage);
    }

    #[test]
    fn reconcile_never_lets_omp_undercut_proxy() {
        let snap = |known_micros: i64, authoritative: bool| GrantUsageSnapshot {
            requests: 1,
            in_flight: 0,
            reported_cost_usd: CostUsd::ZERO,
            known_cost_usd: CostUsd::try_from_micros(known_micros).expect("cost"),
            tokens: TokenUsage::default(),
            cost_authoritative: authoritative,
        };
        let omp_low = Some(CostUsd::try_from_micros(100_000).expect("cost"));
        let omp_high = Some(CostUsd::try_from_micros(900_000).expect("cost"));
        // Proxy knows $0.50: a spoofed-low omp report ($0.10) cannot lower it.
        assert_eq!(
            reconcile_task_cost(&snap(500_000, true), omp_low),
            Some(CostUsd::try_from_micros(500_000).expect("cost"))
        );
        // A higher omp report may only raise the recorded cost.
        assert_eq!(reconcile_task_cost(&snap(500_000, true), omp_high), omp_high);
        // Proxy knows nothing (unpriced model): omp fallback, documented gap.
        assert_eq!(reconcile_task_cost(&snap(0, false), omp_low), omp_low);
        assert_eq!(reconcile_task_cost(&snap(0, false), None), None);
    }

    #[test]
    fn pricing_respects_provider_cache_accounting() {
        let pricing = pricing_for("anthropic/claude-sonnet-4.5").expect("priced");
        // Anthropic: 10 uncached in, 100 cache-write @1.25x, 900 cache-read
        // @0.1x, 42 out -> 30 + 375 + 270 + 630 = 1305 micro-USD.
        let anthropic_usage = TokenUsage {
            input_tokens: 10,
            output_tokens: 42,
            cache_read_tokens: 900,
            cache_write_tokens: 100,
            reasoning_tokens: 0,
        };
        assert_eq!(
            price_usage_micros(Provider::Anthropic, pricing, &anthropic_usage),
            1_305
        );
        // OpenAI: cached tokens are a subset of input (60 uncached + 40
        // cached), reasoning already inside output.
        let openai_pricing = pricing_for("gpt-5.2").expect("priced");
        let openai_usage = TokenUsage {
            input_tokens: 100,
            output_tokens: 50,
            cache_read_tokens: 40,
            cache_write_tokens: 0,
            reasoning_tokens: 20,
        };
        assert_eq!(
            price_usage_micros(Provider::OpenAi, openai_pricing, &openai_usage),
            105 + 7 + 700
        );
        // Google: thoughts bill as output on top of candidates.
        let google_pricing = pricing_for("models/gemini-2.5-flash").expect("priced");
        let google_usage = TokenUsage {
            input_tokens: 1000,
            output_tokens: 200,
            cache_read_tokens: 300,
            cache_write_tokens: 0,
            reasoning_tokens: 50,
        };
        assert_eq!(
            price_usage_micros(Provider::Google, google_pricing, &google_usage),
            210 + 9 + 625
        );
        assert!(pricing_for("some/unpriced-model-9000").is_none());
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
