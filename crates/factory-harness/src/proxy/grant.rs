use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use factory_core::model::CostUsd;
use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use subtle::ConstantTimeEq as _;
use tokio_util::sync::CancellationToken;

use factory_core::mcp::McpTransport;
use secrecy::SecretString;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use super::ProxyState;
use super::egress::EgressHost;
use super::provider::{Provider, ProviderConfig};
use super::server::{error_response, process_request};
use super::{ProxyError, REDACTED};

/// Per-server MCP grant config (host-side only; token never enters sandbox).
#[derive(Clone)]
pub struct McpGrantConfig {
    pub name: String,
    pub transport: McpTransport,
    pub endpoint_url: url::Url,
    pub allowed_tools: Option<HashSet<String>>,
    pub bearer_token: Option<SecretString>,
}

impl std::fmt::Debug for McpGrantConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpGrantConfig")
            .field("name", &self.name)
            .field("transport", &self.transport)
            .field("endpoint_url", &self.endpoint_url)
            .field("allowed_tools", &self.allowed_tools)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

impl McpGrantConfig {
    #[must_use]
    pub fn bearer_value(&self) -> Option<&str> {
        self.bearer_token.as_ref().map(secrecy::ExposeSecret::expose_secret)
    }
}

impl From<&factory_core::mcp::McpServerGrantOffer> for McpGrantConfig {
    fn from(o: &factory_core::mcp::McpServerGrantOffer) -> Self {
        Self {
            name: o.name.clone(),
            transport: o.transport,
            endpoint_url: o.endpoint_url.url().clone(),
            allowed_tools: o
                .allowed_tools
                .as_ref()
                .map(|v| v.iter().cloned().collect()),
            bearer_token: o.access_token.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Grant {
    pub(crate) providers: Vec<Provider>,
    /// Materialized credentials for this task only (issue #52 Phase 2):
    /// tenant-bound secrets decrypted at task start, plus trusted
    /// env-global configs merged as fallback. Zeroized with the grant;
    /// never worker-global.
    pub(crate) provider_configs: std::collections::HashMap<Provider, ProviderConfig>,
    /// Exact request `model` value allowed; `None` allows any model (used
    /// for non-`omp` tasks with no concrete model to pin). `omp_yolo`
    /// tasks always pin the explicit selector's remainder.
    pub(crate) allowed_model: Option<String>,
    /// Remaining run budget bound to the token (enforced client-side by
    /// `omp --max-cost`; recorded here for logging/audit).
    pub(crate) budget_usd: CostUsd,
    /// Endpoints this task may reach via `CONNECT` tunnels (e.g. MCP servers).
    pub(crate) egress_hosts: Vec<EgressHost>,
    pub(crate) mcp_servers: HashMap<String, McpGrantConfig>,
    pub(crate) sse_endpoints: Arc<Mutex<HashMap<String, url::Url>>>,
    pub(crate) limits: GrantLimits,
    pub(crate) usage: Arc<GrantUsage>,
    pub(crate) expires_at: Instant,
    pub(crate) task_label: String,
}

/// RAII revocation handle: dropping it immediately invalidates the token.
pub struct TokenGuard {
    state: Arc<ProxyState>,
    digest: [u8; 32],
    token: String,
    usage: Arc<GrantUsage>,
    socket_task: Option<tokio::task::JoinHandle<()>>,
    socket_path: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for TokenGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenGuard")
            .field("token", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl TokenGuard {
    pub(crate) fn new(
        state: Arc<ProxyState>,
        digest: [u8; 32],
        token: String,
        usage: Arc<GrantUsage>,
    ) -> Self {
        Self {
            state,
            digest,
            token,
            usage,
            socket_task: None,
            socket_path: None,
        }
    }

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

    /// Revokes the grant (dropping the guard: cancel + socket abort +
    /// grant removal) and returns the live usage counters, so the caller
    /// can snapshot *after* in-flight response pumps have flushed their
    /// final usage on teardown instead of racing them.
    pub(crate) fn revoke(self) -> Arc<GrantUsage> {
        let usage = Arc::clone(&self.usage);
        drop(self);
        usage
    }

    /// Serves this grant on a per-task Unix socket at `path` until the guard
    /// is dropped — the proxy's only transport (no shared TCP listener).
    /// Connections are implicitly authenticated as this grant (the socket
    /// only exists inside one task's sandbox mount namespace); provider
    /// routes and allowlisted `CONNECT` tunnels need no token header.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::SocketBind` if the socket's parent directory
    /// cannot be created or the Unix listener cannot be bound at `path`.
    pub fn serve_task_socket(&mut self, path: &Path) -> Result<(), ProxyError> {
        // Double-call must not leak the prior listener task/socket: abort
        // and unlink whatever a previous call installed before rebinding.
        if let Some(old_task) = self.socket_task.take() {
            old_task.abort();
        }
        if let Some(old_path) = self.socket_path.take() {
            drop(std::fs::remove_file(old_path));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        }
        // A stale socket file may not exist; the bind below reports any real failure to clear it.
        drop(std::fs::remove_file(path));
        let listener =
            tokio::net::UnixListener::bind(path).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        // Only the sandbox (same UID via the bind-mount) should reach it.
        // A chmod failure is a hard error (socket would be world-reachable
        // or at least not owner-only): propagate and clean up the bind.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(source) =
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            {
                drop(std::fs::remove_file(path));
                return Err(ProxyError::SocketBind {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
        self.socket_path = Some(path.to_path_buf());
        let state = Arc::clone(&self.state);
        let digest = self.digest;
        let usage = Arc::clone(&self.usage);
        self.socket_task = Some(tokio::spawn(async move {
            let mut backoff = std::time::Duration::from_millis(5);
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        backoff = std::time::Duration::from_millis(5);
                        // Per-task connection cap: excess connections
                        // (idle or otherwise) are dropped at accept, so
                        // one task cannot pin unbounded worker FDs/tasks.
                        let Ok(permit) = Arc::clone(&usage.connection_slots).try_acquire_owned()
                        else {
                            tracing::warn!(
                                "task proxy socket connection cap reached; dropping connection"
                            );
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let cancel = usage.cancel.clone();
                        tokio::spawn(async move {
                            handle_task_connection(conn_state, digest, stream, cancel, permit)
                                .await;
                        });
                    }
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            // EMFILE (24), ENFILE (23), ECONNABORTED (103),
                            // EAGAIN (11) on Linux. ENFILE is transient too:
                            // killing the accept loop on system-wide FD
                            // exhaustion would wedge the task socket.
                            Some(24 | 23 | 103 | 11)
                        ) =>
                    {
                        // Transient: back off (capped) instead of spinning
                        // CPU/log in a tight loop while FDs are exhausted.
                        tracing::warn!(error = %err, backoff_ms = backoff.as_millis(), "task proxy socket accept transient error; retrying with backoff");
                        tokio::time::sleep(backoff).await;
                        backoff = backoff
                            .saturating_mul(2)
                            .min(std::time::Duration::from_secs(1));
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
/// The connection holds one of the grant's connection slots for its whole
/// life, and is torn down the moment the grant is revoked — including when
/// it is idle between (or before any) requests, which no request-level
/// cancellation could otherwise reach.
/// Per-connection slot handed to `CONNECT` handling (see `handle_connect`):
/// the tunnel reuses the connection's permit instead of acquiring a second
/// one, so `max_connections == 1` does not deadlock/starve CONNECT.
pub(crate) type ConnectionPermitSlot =
    Arc<std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>;

async fn handle_task_connection(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    stream: tokio::net::UnixStream,
    cancel: tokio_util::sync::CancellationToken,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let io = hyper_util::rt::TokioIo::new(stream);
    let permit_slot: ConnectionPermitSlot = Arc::new(std::sync::Mutex::new(Some(permit)));
    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let conn_state = Arc::clone(&state);
        let permit_slot = Arc::clone(&permit_slot);
        async move {
            let req = req.map(axum::body::Body::new);
            Ok::<Response<Body>, std::convert::Infallible>(
                process_request(conn_state, digest, req, Some(permit_slot)).await,
            )
        }
    });
    // Slowloris: bound header read time explicitly (10s) with a Tokio
    // timer; without it a client trickling headers pins the connection.
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(10));
    let serve = builder.serve_connection(io, service).with_upgrades();
    tokio::select! {
        () = cancel.cancelled() => {
            tracing::debug!("task proxy socket connection torn down on grant revocation");
        }
        result = serve => {
            if let Err(err) = result {
                tracing::debug!(error = %err, "task proxy socket connection closed");
            }
        }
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
        if let Some(path) = self.socket_path.take() {
            drop(std::fs::remove_file(path));
        }
        // Recover from poisoning on cleanup: revocation must still happen.
        let mut grants = self.state.grants.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        grants.remove(&self.digest);
    }
}

pub(crate) fn token_digest(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// Clones the live grant for `digest` out of the map under a short lock
/// (never held across an `.await`); expired grants are reaped. Digest
/// comparison is constant-time (`subtle`) over the whole map so lookup
/// timing does not reveal a stored digest prefix.
pub(crate) fn grant_for(state: &ProxyState, digest: &[u8; 32]) -> Result<Grant, Response<Body>> {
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
        Some((stored, grant)) => {
            // Cancel in-flight work so expiry really stops spending.
            grant.usage.cancel.cancel();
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

/// Hard per-grant v1 enforcement caps (request count + concurrency +
/// live socket connections/tunnels). Body size is capped by
/// `MAX_REQUEST_BODY_BYTES`; USD spend is soft (see the module docs), not
/// a hard cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantLimits {
    pub max_requests: u64,
    pub max_concurrent: u32,
    /// Maximum simultaneously live task-socket connections plus `CONNECT`
    /// tunnels for this grant. Bounds the file descriptors / tasks one
    /// runaway task can pin on the worker: idle connections and idle
    /// tunnels count, not just requests in flight.
    pub max_connections: u32,
}

impl Default for GrantLimits {
    fn default() -> Self {
        Self {
            max_requests: 512,
            max_concurrent: 8,
            max_connections: 32,
        }
    }
}

/// Live per-grant counters shared by every clone of a [`Grant`]. The
/// `cancel` token is cancelled when the owning [`TokenGuard`] drops, which
/// aborts in-flight upstream sends/streams and `CONNECT` tunnels.
#[derive(Debug)]
pub(crate) struct GrantUsage {
    pub(crate) requests: AtomicU64,
    pub(crate) in_flight: AtomicU64,
    pub(crate) reported_cost_micros: AtomicU64,
    /// Best known USD spend in micro-USD: provider-reported cost where the
    /// provider returns it, else priced from token usage (see
    /// `PRICING_TABLE`). This is the floor the harness trusts for
    /// `TaskOutcome.cost_usd`.
    pub(crate) known_cost_micros: AtomicU64,
    /// Known cost split per provider, parallel to [`Provider::ALL`]
    /// (issue #52 Phase 2: debited per tenant connection at finalization).
    pub(crate) known_cost_micros_by_provider: [AtomicU64; 5],
    /// A response carried token usage that could be neither provider-priced
    /// nor table-priced (unpriced model): known cost is then partial.
    pub(crate) cost_unknown: AtomicBool,
    pub(crate) input_tokens: AtomicU64,
    pub(crate) output_tokens: AtomicU64,
    pub(crate) cache_read_tokens: AtomicU64,
    pub(crate) cache_write_tokens: AtomicU64,
    pub(crate) reasoning_tokens: AtomicU64,
    pub(crate) mcp_requests: AtomicU64,
    pub(crate) mcp_auth_failures: AtomicU64,
    pub(crate) cancel: CancellationToken,
    /// Slots for live task-socket connections and `CONNECT` tunnels
    /// (sized by `GrantLimits::max_connections`). Acquired with
    /// `try_acquire_owned`: excess connections are refused immediately
    /// rather than queued, so a flood cannot grow worker FD usage.
    pub(crate) connection_slots: Arc<tokio::sync::Semaphore>,
}

impl GrantUsage {
    pub(crate) fn new(max_connections: u32) -> Self {
        Self {
            requests: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            reported_cost_micros: AtomicU64::new(0),
            known_cost_micros: AtomicU64::new(0),
            known_cost_micros_by_provider: std::array::from_fn(|_| AtomicU64::new(0)),
            cost_unknown: AtomicBool::new(false),
            input_tokens: AtomicU64::new(0),
            output_tokens: AtomicU64::new(0),
            cache_read_tokens: AtomicU64::new(0),
            cache_write_tokens: AtomicU64::new(0),
            reasoning_tokens: AtomicU64::new(0),
            mcp_requests: AtomicU64::new(0),
            mcp_auth_failures: AtomicU64::new(0),
            cancel: CancellationToken::new(),
            connection_slots: Arc::new(tokio::sync::Semaphore::new(
                usize::try_from(max_connections.max(1)).unwrap_or(usize::MAX),
            )),
        }
    }
}

/// Token usage summed across a grant's responses, all provider dialects
/// normalized: `input`/`output` are the provider's headline counts (for
/// OpenAI/Google, `input` includes the cached subset in
/// `cache_read_tokens`; for Anthropic it excludes cache tokens, which are
/// reported separately). `reasoning_tokens` is informational: Anthropic and
/// `OpenAI` already include it in `output_tokens`, Google reports it apart.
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
    /// `known_cost_usd` split per provider, parallel to
    /// [`Provider::ALL`]; entries sum to `known_cost_usd`.
    pub known_cost_by_provider: [CostUsd; 5],
    /// Summed token usage across completed responses.
    pub tokens: TokenUsage,
    pub mcp_requests: u64,
    pub mcp_auth_failures: u64,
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

/// Atomically increments `counter` iff its current value is strictly less
/// than `limit` (and does not overflow `u64::MAX`), returning the new value
/// on success or the observed value on rejection.
pub(crate) fn try_increment_below(counter: &AtomicU64, limit: u64) -> Result<u64, u64> {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        if current >= limit {
            return Err(current);
        }
        let Some(next) = current.checked_add(1) else {
            return Err(current);
        };
        match counter.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Ok(next),
            Err(observed) => current = observed,
        }
    }
}
/// Saturating counter increment: token/cost counters must never wrap
/// (a wrap would silently understate spend).
pub(crate) fn add_saturating(counter: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        let next = current.saturating_add(delta);
        if next == current {
            return; // already saturated
        }
        match counter.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

impl GrantUsage {
    pub(crate) fn snapshot(&self) -> GrantUsageSnapshot {
        let micros = |v: u64| {
            CostUsd::try_from_micros(i64::try_from(v).unwrap_or(i64::MAX)).unwrap_or(CostUsd::ZERO)
        };
        let known = self.known_cost_micros.load(Ordering::SeqCst);
        GrantUsageSnapshot {
            requests: self.requests.load(Ordering::SeqCst),
            in_flight: self.in_flight.load(Ordering::SeqCst),
            reported_cost_usd: micros(self.reported_cost_micros.load(Ordering::SeqCst)),
            known_cost_usd: micros(known),
            known_cost_by_provider: self
                .known_cost_micros_by_provider
                .each_ref()
                .map(|counter| micros(counter.load(Ordering::SeqCst))),
            mcp_requests: self.mcp_requests.load(Ordering::SeqCst),
            mcp_auth_failures: self.mcp_auth_failures.load(Ordering::SeqCst),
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
pub(crate) struct InFlightGuard {
    usage: Arc<GrantUsage>,
}

impl InFlightGuard {
    pub(crate) fn try_acquire(usage: &Arc<GrantUsage>, max_concurrent: u32) -> Option<Self> {
        try_increment_below(&usage.in_flight, u64::from(max_concurrent))
            .ok()
            .map(|_| Self {
                usage: Arc::clone(usage),
            })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.usage.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Render sandbox `mcp.json`: explicit transport type, proxy URL only,
/// zero headers and zero stdio fields.
#[must_use]
pub fn render_mcp_json(proxy_base: &str, servers: &[McpGrantConfig]) -> String {
    let mut map = serde_json::Map::new();
    for s in servers {
        let ty = match s.transport {
            McpTransport::Http => "http",
            McpTransport::Sse => "sse",
        };
        map.insert(
            s.name.clone(),
            serde_json::json!({"type": ty, "url": format!("{proxy_base}/mcp/{}", s.name)}),
        );
    }
    serde_json::json!({"mcpServers": map}).to_string()
}

/// Static omp overlay disabling project/shared MCP config discovery.
#[must_use]
pub fn render_omp_mcp_config_yml() -> &'static str {
    "mcp:\n  enableProjectConfig: false\n  shared: false\n  notifications: false\n"
}
