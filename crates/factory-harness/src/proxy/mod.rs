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
//! Allowlisted targets are additionally resolved once and refused if they
//! resolve to a non-public address (loopback, private, link-local/metadata,
//! IPv4-mapped forms, …); the tunnel dials the validated `SocketAddr`, never
//! a re-resolved hostname, and plain-HTTP absolute-URI forward-proxy
//! requests are rejected outright.

mod connect;
mod egress;
mod grant;
mod pricing;
mod provider;
mod response;
mod server;
mod support;
mod usage;

#[cfg(test)]
mod tests;

pub use egress::{EgressHost, parse_egress_allowlist};
pub use grant::TokenGuard;
pub use provider::{Provider, ProviderConfig};
pub use support::{
    reconcile_task_cost, redact_json_value, redact_secrets, render_models_yml, resolve_grant_scope,
};
pub use usage::{GrantLimits, GrantUsageSnapshot, TokenUsage};

use axum::Router;
use axum::routing::any;
use factory_core::model::CostUsd;
use secrecy::ExposeSecret as _;
use std::collections::HashMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

use grant::{Grant, token_digest};
use server::handle_request;
use usage::GrantUsage;

/// Replacement text used when scrubbing secrets from captured output.
pub const REDACTED: &str = "[REDACTED]";

#[derive(Debug)]
pub(crate) struct ProxyState {
    pub(crate) configs: HashMap<Provider, ProviderConfig>,
    pub(crate) grants: Mutex<HashMap<[u8; 32], Grant>>,
    pub(crate) client: reqwest::Client,
    /// Test stand-in for DNS+ dial of an allowlisted egress host: maps
    /// `(host, port)` to the loopback listener playing the (already
    /// validated, public) endpoint, since test machines have no public
    /// interface to bind. Never populated outside `cfg(test)`.
    #[cfg(test)]
    pub(crate) test_egress_dial: Mutex<HashMap<(String, u16), SocketAddr>>,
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
            #[cfg(test)]
            test_egress_dial: Mutex::new(HashMap::new()),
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

    /// Registers the loopback listener standing in for an allowlisted
    /// egress host in tests (see `ProxyState::test_egress_dial`).
    #[cfg(test)]
    pub(crate) fn register_test_egress_dial(&self, host: &str, port: u16, addr: SocketAddr) {
        if let Ok(mut map) = self.state.test_egress_dial.lock() {
            map.insert((host.to_ascii_lowercase(), port), addr);
        }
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
        Ok(TokenGuard::new(
            Arc::clone(&self.state),
            digest,
            token,
            usage,
        ))
    }
}

impl Drop for CredentialProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}
