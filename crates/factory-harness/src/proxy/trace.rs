//! Trace records of model calls, and the ledger lock that keeps them in step
//! with the grant's charges.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use chrono::{DateTime, Utc};
use factory_core::model::CostUsd;
use factory_core::trace::{LlmCall, SpanDetail, SpanRecord, SpanStatus, TokenCounts, TraceSink};
use uuid::Uuid;

use super::mcp_trace::McpPending;
use super::provider::Provider;
use super::response_meta::ResponseMeta;
use super::usage::{GrantUsage, TokenUsage};

/// Where a grant's records go, until the grant is closed.
#[derive(Debug)]
pub(crate) struct Ledger {
    pub(super) sink: TraceSink,
    pub(super) closed: bool,
    /// MCP requests still waiting for their answer, by server and id.
    pub(super) mcp: HashMap<(String, String), McpPending>,
}

impl Ledger {
    pub(crate) fn new() -> Mutex<Self> {
        Mutex::new(Self {
            sink: TraceSink::discard(),
            closed: false,
            mcp: HashMap::new(),
        })
    }
}

pub(super) fn duration_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

impl GrantUsage {
    pub(super) fn lock_ledger(&self) -> MutexGuard<'_, Ledger> {
        // Every update leaves the ledger consistent, so a poisoned lock is usable.
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_trace(&self, sink: TraceSink) {
        self.lock_ledger().sink = sink;
    }

    /// Charges and records under one lock: once the grant is closed neither
    /// happens, so a late call is in both totals or neither.
    pub(super) fn settle(&self, call: impl FnOnce() -> Option<SpanRecord>) {
        let ledger = self.lock_ledger();
        if ledger.closed {
            return;
        }
        if let Some(record) = call() {
            ledger.sink.emit(record);
        }
    }

    /// Records unanswered MCP requests as cancelled and takes no more.
    pub(crate) fn close_ledger(&self) {
        let mut ledger = self.lock_ledger();
        if ledger.closed {
            return;
        }
        let pending: Vec<McpPending> = ledger.mcp.drain().map(|(_, call)| call).collect();
        for call in pending {
            let record = call.into_span(SpanStatus::Cancelled, None, Some("request cancelled"));
            ledger.sink.emit(record);
        }
        ledger.closed = true;
        ledger.sink = TraceSink::discard();
    }
}

impl From<TokenUsage> for TokenCounts {
    fn from(tokens: TokenUsage) -> Self {
        let TokenUsage {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            reasoning_tokens,
        } = tokens;
        Self {
            input: input_tokens,
            output: output_tokens,
            cache_read: cache_read_tokens,
            cache_write: cache_write_tokens,
            reasoning: reasoning_tokens,
        }
    }
}

/// What a finished call cost.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Charged {
    pub(super) tokens: TokenCounts,
    pub(super) micros: u64,
    pub(super) estimated: bool,
}

/// One billable model call, from admission to its last byte.
#[derive(Debug)]
pub(super) struct LlmRecord {
    started_at: DateTime<Utc>,
    started: Instant,
    provider: Provider,
    model: Option<String>,
    pub(super) http_status: Option<u16>,
    pub(super) meta: ResponseMeta,
}

impl LlmRecord {
    pub(super) fn new(provider: Provider, model: Option<String>) -> Self {
        Self {
            started_at: Utc::now(),
            started: Instant::now(),
            provider,
            model,
            http_status: None,
            meta: ResponseMeta::default(),
        }
    }

    /// Reads one line of a streamed response.
    pub(super) fn observe_line(&mut self, line: &[u8]) {
        self.meta.observe_line(line, self.started);
    }

    pub(super) fn into_span(
        self,
        status: SpanStatus,
        error: Option<&str>,
        charged: Charged,
    ) -> SpanRecord {
        let cost = i64::try_from(charged.micros)
            .ok()
            .and_then(|micros| CostUsd::try_from_micros(micros).ok())
            .unwrap_or(CostUsd::ZERO);
        SpanRecord {
            id: Uuid::new_v4(),
            started_at: self.started_at,
            duration_ms: duration_ms(self.started),
            status,
            error: error.map(str::to_owned),
            detail: SpanDetail::Llm(LlmCall {
                provider: self.provider.segment().to_owned(),
                model: self.model,
                response_model: self.meta.model,
                response_id: self.meta.id,
                finish_reason: self.meta.finish_reason,
                http_status: self.http_status,
                tokens: charged.tokens,
                cost,
                time_to_first_token_ms: self.meta.first_token_ms,
                estimated: charged.estimated,
            }),
        }
    }
}

/// Records a call Factory refused before it reached the provider.
pub(super) fn record_refusal(
    usage: &GrantUsage,
    provider: Provider,
    model: Option<String>,
    http_status: u16,
    reason: &str,
) {
    let mut record = LlmRecord::new(provider, model);
    record.http_status = Some(http_status);
    usage.settle(|| Some(record.into_span(SpanStatus::Refused, Some(reason), Charged::default())));
}

/// A call that is being sent. Dropped before a response arrives (client gone
/// or grant revoked) it is recorded as cancelled, with the estimate that
/// stays charged.
pub(super) struct PendingCall {
    usage: Arc<GrantUsage>,
    record: Option<LlmRecord>,
    /// The pre-charged estimate.
    pub(super) standing_micros: u64,
}

impl PendingCall {
    pub(super) fn new(usage: &Arc<GrantUsage>, record: Option<LlmRecord>) -> Self {
        Self {
            usage: Arc::clone(usage),
            record,
            standing_micros: 0,
        }
    }

    /// Hands the record to whoever follows the response.
    pub(super) fn into_record(mut self) -> Option<LlmRecord> {
        self.record.take()
    }

    pub(super) fn fail(mut self, status: SpanStatus, error: &str) {
        self.emit(status, error);
    }

    fn emit(&mut self, status: SpanStatus, error: &str) {
        let charged = Charged {
            tokens: TokenCounts::default(),
            micros: self.standing_micros,
            estimated: self.standing_micros > 0,
        };
        if let Some(record) = self.record.take() {
            self.usage
                .settle(|| Some(record.into_span(status, Some(error), charged)));
        }
    }
}

impl Drop for PendingCall {
    fn drop(&mut self) {
        self.emit(SpanStatus::Cancelled, "request cancelled");
    }
}
