//! Per-grant limits, live usage counters and admission primitives.
use factory_core::model::CostUsd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use super::provider::Provider;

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
    /// Admission limits and deadlines for the MCP reverse proxy.
    pub mcp: McpLimits,
}

/// Per-grant MCP limits, counted apart from LLM provider requests so tool
/// traffic cannot exhaust the model allowance (or the reverse).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpLimits {
    pub max_requests: u64,
    /// Simultaneously active requests, including open SSE streams.
    pub max_concurrent: u32,
    /// Deadline for response headers plus a buffered (non-SSE) body.
    pub response_timeout: Duration,
    /// Longest silence tolerated on an SSE stream.
    pub idle_timeout: Duration,
}

impl Default for McpLimits {
    fn default() -> Self {
        Self {
            max_requests: 1024,
            max_concurrent: 16,
            response_timeout: Duration::from_secs(120),
            idle_timeout: Duration::from_secs(300),
        }
    }
}

impl Default for GrantLimits {
    fn default() -> Self {
        Self {
            max_requests: 512,
            max_concurrent: 8,
            max_connections: 32,
            mcp: McpLimits::default(),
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
    /// Settled USD spend charged to the grant in micro-USD: provider-reported
    /// cost where the provider returns it, else priced from token usage (see
    /// `PRICING_TABLE`), else a conservative estimate for finished/aborted
    /// calls. Admission checks this settled total so in-flight worst-case
    /// reservations do not refuse parallel requests.
    pub(crate) known_cost_micros: AtomicU64,
    /// Settled known cost split per provider, parallel to [`Provider::ALL`]
    /// (issue #52 Phase 2: debited per tenant connection at finalization).
    pub(crate) known_cost_micros_by_provider: [AtomicU64; 5],
    /// Worst-case estimates reserved for currently in-flight requests
    /// (owned by live [`EstimateChargeGuard`]s). Excluded from admission
    /// budget checks and added into [`GrantUsage::snapshot`] so final cost
    /// reconciliation never drops an unsettled in-flight call.
    pub(crate) reserved_cost_micros: AtomicU64,
    /// In-flight reserved estimates split per provider, parallel to
    /// [`Provider::ALL`].
    pub(crate) reserved_cost_micros_by_provider: [AtomicU64; 5],
    /// Some response lacked final usage or a known price, so
    /// `known_cost_micros` includes an estimate.
    pub(crate) cost_unknown: AtomicBool,
    /// Ensures the fallback-pricing warning is emitted at most once per grant.
    pub(crate) fallback_pricing_warned: AtomicBool,
    pub(crate) input_tokens: AtomicU64,
    pub(crate) output_tokens: AtomicU64,
    pub(crate) cache_read_tokens: AtomicU64,
    pub(crate) cache_write_tokens: AtomicU64,
    pub(crate) reasoning_tokens: AtomicU64,
    pub(crate) mcp_requests: AtomicU64,
    pub(crate) mcp_auth_failures: AtomicU64,
    pub(crate) cancel: CancellationToken,
    /// Trace records, closed with the grant.
    pub(crate) ledger: std::sync::Mutex<super::trace::Ledger>,
    /// Slots for live task-socket connections and `CONNECT` tunnels
    /// (sized by `GrantLimits::max_connections`). Acquired with
    /// `try_acquire_owned`: excess connections are refused immediately
    /// rather than queued, so a flood cannot grow worker FD usage.
    pub(crate) connection_slots: Arc<tokio::sync::Semaphore>,
    /// Slots for active MCP requests (`McpLimits::max_concurrent`); the
    /// permit lives as long as the response body.
    pub(crate) mcp_slots: Arc<tokio::sync::Semaphore>,
}

impl GrantUsage {
    pub(crate) fn new(limits: &GrantLimits) -> Self {
        Self {
            requests: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            reported_cost_micros: AtomicU64::new(0),
            known_cost_micros: AtomicU64::new(0),
            known_cost_micros_by_provider: std::array::from_fn(|_| AtomicU64::new(0)),
            reserved_cost_micros: AtomicU64::new(0),
            reserved_cost_micros_by_provider: std::array::from_fn(|_| AtomicU64::new(0)),
            cost_unknown: AtomicBool::new(false),
            fallback_pricing_warned: AtomicBool::new(false),
            input_tokens: AtomicU64::new(0),
            output_tokens: AtomicU64::new(0),
            cache_read_tokens: AtomicU64::new(0),
            cache_write_tokens: AtomicU64::new(0),
            reasoning_tokens: AtomicU64::new(0),
            mcp_requests: AtomicU64::new(0),
            mcp_auth_failures: AtomicU64::new(0),
            cancel: CancellationToken::new(),
            ledger: super::trace::Ledger::new(),
            connection_slots: Arc::new(tokio::sync::Semaphore::new(
                usize::try_from(limits.max_connections.max(1)).unwrap_or(usize::MAX),
            )),
            mcp_slots: Arc::new(tokio::sync::Semaphore::new(
                usize::try_from(limits.mcp.max_concurrent).unwrap_or(usize::MAX),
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
    /// Spend charged for finished responses: provider-reported,
    /// table-priced, or estimated high when usage or price is unknown.
    pub known_cost_usd: CostUsd,
    /// `known_cost_usd` split per provider, parallel to
    /// [`Provider::ALL`]; entries sum to `known_cost_usd`.
    pub known_cost_by_provider: [CostUsd; 5],
    /// Summed token usage across completed responses.
    pub tokens: TokenUsage,
    pub mcp_requests: u64,
    pub mcp_auth_failures: u64,
    /// True when `known_cost_usd` contains no estimate: every billable
    /// response carried final usage and a price.
    pub cost_authoritative: bool,
}

impl GrantUsageSnapshot {
    /// Proxy-computed cost when none of it is an estimate.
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

/// Saturating counter decrement: never wraps below zero.
fn sub_saturating(counter: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        let next = current.saturating_sub(delta);
        if next == current {
            return;
        }
        match counter.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

fn micros_to_cost(v: u64) -> CostUsd {
    CostUsd::try_from_micros(i64::try_from(v).unwrap_or(i64::MAX)).unwrap_or(CostUsd::ZERO)
}

impl GrantUsage {
    /// Settled USD spend (finished and aborted calls only, excluding
    /// in-flight estimate reservations). Used for admission-time budget
    /// checks so parallel requests are not refused by worst-case estimates
    /// of calls still in flight.
    pub(crate) fn settled_cost_usd(&self) -> CostUsd {
        micros_to_cost(self.known_cost_micros.load(Ordering::SeqCst))
    }

    /// Logs once per grant when a model falls back to `FALLBACK_PRICING`.
    pub(crate) fn warn_fallback_pricing_once(&self, provider: Provider, model: Option<&str>) {
        if !self.fallback_pricing_warned.swap(true, Ordering::SeqCst) {
            tracing::warn!(
                provider = provider.segment(),
                model = model.unwrap_or("<unknown>"),
                "model not found in pricing table; charging fallback rate (set FACTORY_PRICING_JSON to override)"
            );
        }
    }

    /// Charges `micros` to the grant's settled spend and to `provider`'s share.
    pub(crate) fn charge(&self, provider: Provider, micros: u64) {
        add_saturating(&self.known_cost_micros, micros);
        if let Some(counter) = self.known_cost_micros_by_provider.get(provider.idx()) {
            add_saturating(counter, micros);
        }
    }

    /// Reserves `micros` for an in-flight request without counting it as
    /// settled spend during admission.
    pub(crate) fn reserve(&self, provider: Provider, micros: u64) {
        add_saturating(&self.reserved_cost_micros, micros);
        if let Some(counter) = self.reserved_cost_micros_by_provider.get(provider.idx()) {
            add_saturating(counter, micros);
        }
    }

    /// Releases a previous [`GrantUsage::reserve`] when the request is
    /// refunded or replaced by real usage.
    pub(crate) fn release_reservation(&self, provider: Provider, micros: u64) {
        sub_saturating(&self.reserved_cost_micros, micros);
        if let Some(counter) = self.reserved_cost_micros_by_provider.get(provider.idx()) {
            sub_saturating(counter, micros);
        }
    }

    /// Promotes an in-flight reservation into settled spend (e.g. when a
    /// request ends before headers). Charges settled spend before releasing
    /// the reservation so a concurrent [`GrantUsage::snapshot`] never dips.
    pub(crate) fn settle_reservation(&self, provider: Provider, micros: u64) {
        self.charge(provider, micros);
        self.release_reservation(provider, micros);
    }

    pub(crate) fn snapshot(&self) -> GrantUsageSnapshot {
        let reserved = self.reserved_cost_micros.load(Ordering::SeqCst);
        let known = self
            .known_cost_micros
            .load(Ordering::SeqCst)
            .saturating_add(reserved);
        let known_cost_by_provider = std::array::from_fn(|idx| {
            let settled = self
                .known_cost_micros_by_provider
                .get(idx)
                .map_or(0, |counter| counter.load(Ordering::SeqCst));
            let in_flight_reserved = self
                .reserved_cost_micros_by_provider
                .get(idx)
                .map_or(0, |counter| counter.load(Ordering::SeqCst));
            micros_to_cost(settled.saturating_add(in_flight_reserved))
        });
        GrantUsageSnapshot {
            requests: self.requests.load(Ordering::SeqCst),
            in_flight: self.in_flight.load(Ordering::SeqCst),
            reported_cost_usd: micros_to_cost(self.reported_cost_micros.load(Ordering::SeqCst)),
            known_cost_usd: micros_to_cost(known),
            known_cost_by_provider,
            mcp_requests: self.mcp_requests.load(Ordering::SeqCst),
            mcp_auth_failures: self.mcp_auth_failures.load(Ordering::SeqCst),
            tokens: TokenUsage {
                input_tokens: self.input_tokens.load(Ordering::SeqCst),
                output_tokens: self.output_tokens.load(Ordering::SeqCst),
                cache_read_tokens: self.cache_read_tokens.load(Ordering::SeqCst),
                cache_write_tokens: self.cache_write_tokens.load(Ordering::SeqCst),
                reasoning_tokens: self.reasoning_tokens.load(Ordering::SeqCst),
            },
            cost_authoritative: !self.cost_unknown.load(Ordering::SeqCst) && reserved == 0,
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

/// Estimate charged to the grant when a billable request is handed to the
/// HTTP client, so a request that ends before response headers (client
/// disconnect, grant revocation, timeout) is still billed: the provider
/// may have done the work. The response pump refunds it and charges the
/// real usage on finish; it is refunded early only when the request
/// certainly never reached the provider (failed connect, error status).
/// Dropping the guard deliberately keeps the charge.
pub(crate) struct EstimateChargeGuard {
    usage: Arc<GrantUsage>,
    provider: Provider,
    micros: u64,
    armed: bool,
}

impl EstimateChargeGuard {
    pub(crate) fn charge(usage: &Arc<GrantUsage>, provider: Provider, micros: u64) -> Option<Self> {
        (micros > 0).then(|| {
            usage.reserve(provider, micros);
            Self {
                usage: Arc::clone(usage),
                provider,
                micros,
                armed: true,
            }
        })
    }

    /// What is still reserved for this request.
    pub(crate) const fn standing_micros(&self) -> u64 {
        if self.armed { self.micros } else { 0 }
    }

    pub(crate) fn refund(&mut self) {
        if self.armed {
            self.usage.release_reservation(self.provider, self.micros);
            self.armed = false;
        }
    }
}

impl Drop for EstimateChargeGuard {
    /// An armed guard dropped without a refund means the request ended
    /// without real usage (client disconnect, revocation, timeout):
    /// promote the reservation into settled spend and mark the total
    /// non-authoritative.
    fn drop(&mut self) {
        if self.armed {
            self.usage.settle_reservation(self.provider, self.micros);
            self.usage.cost_unknown.store(true, Ordering::SeqCst);
        }
    }
}
