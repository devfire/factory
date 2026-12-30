//! Host-side credential proxy for sandboxed `omp` LLM calls.
//!
//! The worker holds the real provider API keys; the sandbox only receives a
//! per-task ephemeral token plus per-provider proxy base URLs, delivered via a
//! read-only `models.yml` (see `omp` custom-models docs). There is no shared
//! TCP listener: the only transport is the per-task Unix socket (below),
//! whose possession authenticates the grant (provider + model allowlist,
//! expiry, revocation). The proxy injects the real provider credential, and
//! streams the upstream response back without buffering it.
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
//! e.g. `OpenRouter`) where present. The harness reconciles this against
//! `omp`'s self-reported stdout cost — a compromised agent can spoof the
//! latter, so it may only ever *raise* the recorded cost, never lower it
//! below the proxy's floor (see `bwrap`). Spend it cannot measure is charged
//! high rather than ignored: models missing from the pricing table bill at a
//! fallback rate, and responses without final usage bill an estimate from the
//! request and the bytes relayed. Admission-time budget refusal stays
//! soft/post-hoc: it uses the spend charged for *finished* responses.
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

mod billing;
mod egress;
mod grant;
mod hosted;
pub(crate) mod mcp;
mod mcp_client;
mod mcp_preflight;
mod mcp_relay;
pub(crate) mod mcp_sse;
mod mcp_trace;
mod pricing;
mod provider;
mod response;
mod response_meta;
mod send;
mod server;
mod trace;
mod upstream;
mod usage;

#[cfg(test)]
mod tests;

pub use egress::{EgressHost, EgressNetworkPolicy, PinnedEgressResolver, parse_egress_allowlist};
pub use grant::TokenGuard;
pub use grant::{McpGrantConfig, render_mcp_json, render_omp_mcp_config_yml};
pub use mcp_client::McpHttpClient;
pub use mcp_preflight::{PreflightError, preflight_check_mcp_server};
pub use mcp_sse::{
    MAX_SSE_EVENT_BYTES, SseEndpoints, SseFrameTransformer, SseTransformConfig, SseTransformError,
};
pub use pricing::{PRICING_ENV_VAR, PricingConfigError};
pub use provider::{
    BedrockAuth, GrantScopeError, Provider, ProviderConfig, redact_bytes, redact_json_value,
    redact_secrets, render_models_yml, resolve_grant_scope,
};
pub use response::reconcile_task_cost;
pub use usage::{GrantLimits, GrantUsageSnapshot, McpLimits, TokenUsage};

use factory_core::model::CostUsd;
use std::collections::HashMap;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use grant::{Grant, token_digest};
use usage::GrantUsage;

/// Replacement text used when scrubbing secrets from captured output.
pub const REDACTED: &str = "[REDACTED]";

#[derive(Debug)]
pub(crate) struct ProxyState {
    pub(crate) grants: Mutex<HashMap<[u8; 32], Grant>>,
    pub(crate) client: reqwest::Client,
    /// Providers the operator exempts from the hosted-tool policy.
    pub(crate) hosted_tools: Vec<Provider>,
    pub(crate) pricing: Arc<pricing::PricingTable>,
    pub(crate) mcp_client: Arc<McpHttpClient>,
    // Write-only handle: registrations insert into the shared map the MCP
    // resolver already cloned; kept so late registrations stay visible.
    #[allow(dead_code)]
    pub(crate) mcp_overrides: egress::SharedOverrides,
    /// Test stand-in for DNS+ dial of an allowlisted egress host: maps
    /// `(host, port)` to the loopback listener playing the (already
    /// validated, public) endpoint, since test machines have no public
    /// interface to bind. Never populated outside `cfg(test)`.
    #[cfg(test)]
    pub(crate) test_egress_dial: Mutex<HashMap<(String, u16), std::net::SocketAddr>>,
}

/// Errors starting the credential proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("failed to build proxy HTTP client: {0}")]
    Client(#[from] reqwest::Error),
    #[error("failed to read randomness for proxy token: {0}")]
    Random(std::io::Error),
    #[error("invalid egress allowlist entry: {0:?}")]
    InvalidEgress(String),
    #[error("failed to bind task proxy socket at {path}: {source}")]
    SocketBind {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("proxy grants mutex poisoned")]
    Poisoned,
    #[error("invalid pricing configuration: {0}")]
    Pricing(#[from] pricing::PricingConfigError),
}

/// Host-side credential proxy state. No listener of its own: each grant is
/// served only on its per-task Unix socket ([`TokenGuard::serve_task_socket`]),
/// bridged to a loopback port inside that task's sandbox by
/// `factory-netbridge`. Same-host processes without the socket cannot reach
/// the proxy at all.
#[derive(Debug)]
pub struct CredentialProxy {
    state: Arc<ProxyState>,
}

impl CredentialProxy {
    /// Creates the proxy. Nothing is bound; call
    /// [`TokenGuard::serve_task_socket`] per task to serve a grant.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::Client` if the internal HTTP client (configured
    /// to never follow redirects) cannot be built.
    /// Create with an MCP egress policy (private-network opt-in hosts).
    /// # Errors
    /// Returns `ProxyError::Client` if an HTTP client cannot be built.
    pub fn with_mcp_egress_policy(
        policy: &EgressNetworkPolicy,
        hosted_tools: Vec<Provider>,
    ) -> Result<Self, ProxyError> {
        Self::with_policy(policy, hosted_tools)
    }

    /// Creates the proxy with the default MCP egress policy. Nothing is
    /// bound; call [`TokenGuard::serve_task_socket`] per task.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::Client` if an internal HTTP client cannot be built.
    pub fn new() -> Result<Self, ProxyError> {
        Self::with_policy(&EgressNetworkPolicy::default(), Vec::new())
    }

    fn with_policy(
        mcp_policy: &EgressNetworkPolicy,
        hosted_tools: Vec<Provider>,
    ) -> Result<Self, ProxyError> {
        let pricing = Arc::new(pricing::PricingTable::from_env()?);
        Self::with_policy_and_pricing(mcp_policy, hosted_tools, pricing)
    }

    #[cfg(test)]
    pub(crate) fn with_pricing_json(raw: &str) -> Result<Self, ProxyError> {
        let pricing = Arc::new(pricing::PricingTable::from_json(raw)?);
        Self::with_policy_and_pricing(&EgressNetworkPolicy::default(), Vec::new(), pricing)
    }

    fn with_policy_and_pricing(
        mcp_policy: &EgressNetworkPolicy,
        hosted_tools: Vec<Provider>,
        pricing: Arc<pricing::PricingTable>,
    ) -> Result<Self, ProxyError> {
        let mcp_overrides: egress::SharedOverrides = Arc::new(Mutex::new(HashMap::new()));
        let mcp_client = Arc::new(McpHttpClient::new(mcp_policy.clone(), &mcp_overrides)?);
        let state = Arc::new(ProxyState {
            grants: Mutex::new(HashMap::new()),
            mcp_client,
            mcp_overrides,
            hosted_tools,
            pricing,
            #[cfg(test)]
            test_egress_dial: Mutex::new(HashMap::new()),
            // Never follow redirects: a redirected request would carry the
            // injected real provider key to an attacker-chosen host.
            client: factory_egress::outbound_client(&factory_egress::ClientTimeouts {
                connect: Duration::from_secs(10),
                // No total or client-level read timeout: reqwest's `read_timeout`
                // also applies while waiting for response headers, which would cut
                // off non-streaming generations and silent reasoning models. Waiting
                // for headers is bounded by the grant's `cancel` token (TTL or
                // revocation); once headers arrive, `ResponsePump` enforces
                // `STREAM_IDLE_TIMEOUT` between body chunks.
                total: None,
                read: None,
            })
            .build()?,
        });
        Ok(Self { state })
    }

    /// Host-side pinned MCP HTTP client (preflight + proxy share it).
    #[must_use]
    pub fn mcp_client(&self) -> &McpHttpClient {
        &self.state.mcp_client
    }

    /// Registers the loopback listener standing in for an allowlisted
    /// egress host in tests (see `ProxyState::test_egress_dial`).
    #[cfg(test)]
    pub(crate) fn register_test_egress_dial(
        &self,
        host: &str,
        port: u16,
        addr: std::net::SocketAddr,
    ) {
        let mut map = self
            .state
            .test_egress_dial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert((host.to_ascii_lowercase(), port), addr);
    }

    /// Register loopback override for MCP upstream resolution (tests only).
    #[cfg(any(test, feature = "test-support"))]
    pub fn register_mcp_test_override(&self, host: &str, port: u16, addr: std::net::SocketAddr) {
        self.state
            .mcp_overrides
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((host.to_ascii_lowercase(), port), addr);
    }

    /// Mints a per-task token valid for `ttl` (callers pass the remaining
    /// time to the task deadline), carrying this task's materialized
    /// provider configs (issue #52 Phase 2: per-grant, never global).
    /// Dropping the returned guard revokes it.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::Random` if 32 random bytes for the token cannot
    /// be read from `/dev/urandom`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        &self,
        provider_configs: Vec<ProviderConfig>,
        allowed_model: Option<String>,
        budget_usd: CostUsd,
        egress_hosts: Vec<EgressHost>,
        limits: GrantLimits,
        ttl: Duration,
        task_label: String,
    ) -> Result<TokenGuard, ProxyError> {
        self.mint_with_mcp(
            provider_configs,
            allowed_model,
            budget_usd,
            egress_hosts,
            limits,
            ttl,
            task_label,
            Vec::new(),
        )
    }

    /// Mint with per-task MCP server grants.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::Random` if 32 random bytes for the token cannot
    /// be read from `/dev/urandom`, or `ProxyError::Poisoned` if the grants
    /// mutex is poisoned.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_with_mcp(
        &self,
        provider_configs: Vec<ProviderConfig>,
        allowed_model: Option<String>,
        budget_usd: CostUsd,
        egress_hosts: Vec<EgressHost>,
        limits: GrantLimits,
        ttl: Duration,
        task_label: String,
        mcp_servers: Vec<McpGrantConfig>,
    ) -> Result<TokenGuard, ProxyError> {
        let mut raw = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut raw))
            .map_err(ProxyError::Random)?;
        let token = format!("factory-proxy.{}", hex::encode(raw));
        let digest = token_digest(&token);
        let usage = Arc::new(GrantUsage::new(&limits));
        let providers: Vec<Provider> = provider_configs.iter().map(|c| c.provider).collect();
        let grant = Grant {
            providers,
            provider_configs: provider_configs
                .into_iter()
                .map(|c| (c.provider, c))
                .collect(),
            allowed_model,
            budget_usd,
            egress_hosts,
            mcp_servers: mcp_servers
                .into_iter()
                .map(|c| (c.name.clone(), c))
                .collect(),
            sse_endpoints: SseEndpoints::default(),
            limits,
            usage: Arc::clone(&usage),
            expires_at: Instant::now()
                .checked_add(ttl)
                .unwrap_or_else(std::time::Instant::now),
            task_label,
        };
        tracing::debug!(
            task = %grant.task_label,
            budget_micros_usd = grant.budget_usd.as_micros(),
            ttl_secs = ttl.as_secs(),
            "minted LLM proxy token"
        );
        // Poison is a hard error: silently dropping the insert would hand
        // out a guard that can never authorize (every request 401s).
        let mut grants = self.state.grants.lock().map_err(|_| ProxyError::Poisoned)?;
        grants.insert(digest, grant);
        drop(grants);
        // Proactive TTL expiry: cancel + reap the grant at `expires_at` so
        // open CONNECT tunnels/connections are torn down past TTL, not
        // only lazily on the next new request. Best-effort when called
        // outside a Tokio runtime (tests calling `mint` synchronously):
        // lazy expiry in `grant_for` still applies there.
        if tokio::runtime::Handle::try_current().is_ok() {
            let state = Arc::clone(&self.state);
            let usage = Arc::clone(&usage);
            tokio::spawn(async move {
                tokio::time::sleep(ttl).await;
                usage.cancel.cancel();
                if let Ok(mut grants) = state.grants.lock() {
                    grants.remove(&digest);
                } else if let Err(poisoned) = state.grants.lock() {
                    poisoned.into_inner().remove(&digest);
                }
            });
        }
        Ok(TokenGuard::new(
            Arc::clone(&self.state),
            digest,
            token,
            usage,
        ))
    }
}
