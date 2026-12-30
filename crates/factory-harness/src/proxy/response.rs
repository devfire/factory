use axum::body::{Body, Bytes};
use factory_core::model::CostUsd;
use futures_util::StreamExt as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::billing::{RequestEstimate, estimate_tokens, is_error_only_body};
use super::provider::Provider;
use super::trace::{Charged, LlmRecord};
use super::usage::{
    EstimateChargeGuard, GrantUsage, GrantUsageSnapshot, InFlightGuard, TokenUsage, add_saturating,
};
use factory_core::trace::SpanStatus;

/// Cap on response bytes retained (rolling tail) for usage/cost extraction.
/// Final SSE usage chunks live at the end; streaming is never buffered whole.
const MAX_COST_SCAN_BYTES: usize = 512 * 1024;
/// Cap on one buffered SSE line while parsing usage incrementally: a
/// longer line is scanned in bounded windows and flags `cost_unknown`.
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
/// Overlap retained when sliding a truncated SSE line window so a trailing
/// `"usage":{...}` object straddling `MAX_SSE_LINE_BYTES` stays intact.
const TRUNCATED_LINE_OVERLAP_BYTES: usize = 4 * 1024;
/// Longest silence tolerated between upstream response body chunks once
/// headers have arrived. Waiting for headers is bounded by the grant
/// deadline instead so non-streaming calls and silent reasoning models
/// are not cut off prematurely.
const STREAM_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

const USAGE_FIELDS: &[&str] = &[
    "input_tokens",
    "prompt_tokens",
    "output_tokens",
    "completion_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "cost",
    "total_cost",
];

const USAGE_METADATA_FIELDS: &[&str] = &[
    "promptTokenCount",
    "candidatesTokenCount",
    "cachedContentTokenCount",
    "thoughtsTokenCount",
];

fn is_non_empty_object(value: &serde_json::Value) -> bool {
    value.as_object().is_some_and(|obj| !obj.is_empty())
}

fn has_numeric_field(value: &serde_json::Value, fields: &[&str]) -> bool {
    value.as_object().is_some_and(|obj| {
        fields
            .iter()
            .any(|field| obj.get(*field).is_some_and(serde_json::Value::is_number))
    })
}

fn scan_fragment_key(
    fragment: &[u8],
    needle: &[u8],
    wrap_key: &str,
    required_fields: &[&str],
) -> ResponseUsage {
    let mut merged = ResponseUsage::default();
    let mut search_from = 0;
    while search_from < fragment.len() {
        let Some(slice) = fragment.get(search_from..) else {
            break;
        };
        let Some(rel) = slice
            .windows(needle.len())
            .position(|window| window == needle)
        else {
            break;
        };
        let key_start = search_from.saturating_add(rel);
        let after_key = key_start.saturating_add(needle.len());
        // Skip escaped quotes inside JSON string literals (`\"usage\"`).
        let escaped = key_start
            .checked_sub(1)
            .and_then(|idx| fragment.get(idx))
            .is_some_and(|&b| b == b'\\');
        if escaped {
            search_from = after_key;
            continue;
        }
        let Some(rest) = fragment.get(after_key..) else {
            break;
        };
        let ws_len = rest
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        if rest.get(ws_len) != Some(&b':') {
            search_from = after_key;
            continue;
        }
        let value_start = after_key.saturating_add(ws_len).saturating_add(1);
        let Some(value_slice) = fragment.get(value_start..) else {
            break;
        };
        let mut stream =
            serde_json::Deserializer::from_slice(value_slice).into_iter::<serde_json::Value>();
        if let Some(Ok(usage_value)) = stream.next()
            && has_numeric_field(&usage_value, required_fields)
        {
            let mut wrapper = serde_json::Map::with_capacity(1);
            wrapper.insert(wrap_key.to_owned(), usage_value);
            merged.merge(&usage_from_json(&serde_json::Value::Object(wrapper)));
        }
        search_from = after_key;
    }
    merged
}

/// Extracts usage from a fragment that is not a well-formed `data:` line
/// (e.g. a window or tail of an over-long `response.completed` line):
/// scans for unescaped `"usage": {...}` / `"usageMetadata": {...}` objects
/// carrying recognized numeric usage fields and merges every match.
/// A salvaged fragment cannot be told apart from provider-echoed or
/// model-written text, so its `cost` is never trusted (the caller
/// prices from the table instead) and it never counts as final usage.
fn usage_from_fragment(fragment: &[u8]) -> ResponseUsage {
    let mut merged = scan_fragment_key(fragment, b"\"usage\"", "usage", USAGE_FIELDS);
    merged.merge(&scan_fragment_key(
        fragment,
        b"\"usageMetadata\"",
        "usageMetadata",
        USAGE_METADATA_FIELDS,
    ));
    merged.reported_cost_micros = None;
    merged.is_final = false;
    merged
}

/// Usage carried by one SSE `data:` line, if it parses as JSON.
fn usage_from_data_line(line: &[u8]) -> ResponseUsage {
    let text = String::from_utf8_lossy(line);
    let Some(data) = text.trim().strip_prefix("data:") else {
        return ResponseUsage::default();
    };
    let data = data.trim();
    if data.is_empty() || data == "[DONE]" {
        return ResponseUsage::default();
    }
    serde_json::from_str::<serde_json::Value>(data).map_or_default(|value| usage_from_json(&value))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ResponseUsage {
    pub(crate) tokens: TokenUsage,
    /// Provider-reported USD; `Some(0)` is a free response.
    pub(crate) reported_cost_micros: Option<u64>,
    pub(crate) has_usage: bool,
    /// The counts are the response's last word, not a running total.
    is_final: bool,
}

impl ResponseUsage {
    /// Merges a later sighting: SSE usage reports are cumulative/final, so
    /// per-field max (not sum) avoids double-counting streamed chunks.
    fn merge(&mut self, other: &Self) {
        self.tokens.input_tokens = self.tokens.input_tokens.max(other.tokens.input_tokens);
        self.tokens.output_tokens = self.tokens.output_tokens.max(other.tokens.output_tokens);
        self.tokens.cache_read_tokens = self
            .tokens
            .cache_read_tokens
            .max(other.tokens.cache_read_tokens);
        self.tokens.cache_write_tokens = self
            .tokens
            .cache_write_tokens
            .max(other.tokens.cache_write_tokens);
        self.tokens.reasoning_tokens = self
            .tokens
            .reasoning_tokens
            .max(other.tokens.reasoning_tokens);
        self.reported_cost_micros = self.reported_cost_micros.max(other.reported_cost_micros);
        self.has_usage |= other.has_usage;
        self.is_final |= other.is_final;
    }
}

fn json_u64(value: Option<&serde_json::Value>) -> u64 {
    value.and_then(serde_json::Value::as_u64).unwrap_or(0)
}

/// Provider-reported USD in micro-USD. `OpenRouter` with the tenant's own
/// key (`is_byok`) reports only its fee in `cost`; the model spend is in
/// `cost_details.upstream_inference_cost`. Without that field the fee
/// alone would under-record the spend, so the cost is ignored and the
/// caller prices from the table instead.
fn reported_cost_micros(usage: &serde_json::Value) -> Option<u64> {
    let cost = usage
        .get("cost")
        .or_else(|| usage.get("total_cost"))
        .and_then(serde_json::Value::as_f64)
        .map(usd_f64_to_micros);
    if usage.get("is_byok") == Some(&serde_json::Value::Bool(true)) {
        let upstream = usage
            .get("cost_details")
            .and_then(|details| details.get("upstream_inference_cost"))
            .and_then(serde_json::Value::as_f64)
            .map(usd_f64_to_micros)?;
        Some(cost.unwrap_or(0).saturating_add(upstream))
    } else {
        cost
    }
}

/// Extracts normalized usage from one JSON payload in any provider
/// dialect: Anthropic `usage` (`message.usage` in `message_start`),
/// OpenAI/OpenRouter `usage` (incl. `*_tokens_details`), Google
/// `usageMetadata`, plus provider-reported `usage.cost`.
fn usage_from_json(value: &serde_json::Value) -> ResponseUsage {
    if let Some(meta) = value
        .get("usageMetadata")
        .filter(|v| is_non_empty_object(v))
    {
        return ResponseUsage {
            tokens: TokenUsage {
                input_tokens: json_u64(meta.get("promptTokenCount")),
                output_tokens: json_u64(meta.get("candidatesTokenCount")),
                cache_read_tokens: json_u64(meta.get("cachedContentTokenCount")),
                cache_write_tokens: 0,
                reasoning_tokens: json_u64(meta.get("thoughtsTokenCount")),
            },
            reported_cost_micros: None,
            has_usage: true,
            // Every streamed chunk counts so far; the one that finishes a
            // candidate has the totals. A blocked prompt has no candidates.
            is_final: value
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .is_none_or(|candidates| {
                    candidates.iter().any(|c| {
                        c.get("finishReason")
                            .is_some_and(serde_json::Value::is_string)
                    })
                }),
        };
    }
    let Some((usage, is_final)) = value
        .get("usage")
        .filter(|v| is_non_empty_object(v))
        // OpenAI Responses API: `response.completed` carries the final
        // `response.usage` (input/output tokens, incl. cached/reasoning).
        // Intermediate events (`response.created`, `response.in_progress`)
        // carry `"usage": null`, which must NOT count as `has_usage`.
        .or_else(|| {
            value
                .get("response")
                .and_then(|r| r.get("usage"))
                .filter(|v| is_non_empty_object(v))
        })
        .map(|usage| (usage, true))
        // Anthropic `message_start`: input is known, output has only begun.
        .or_else(|| {
            value
                .get("message")
                .and_then(|m| m.get("usage"))
                .filter(|v| is_non_empty_object(v))
                .map(|usage| (usage, false))
        })
    else {
        return ResponseUsage::default();
    };
    let detail = |key: &str| usage.get(key);
    ResponseUsage {
        tokens: TokenUsage {
            input_tokens: json_u64(
                usage
                    .get("input_tokens")
                    .or_else(|| usage.get("prompt_tokens")),
            ),
            output_tokens: json_u64(
                usage
                    .get("output_tokens")
                    .or_else(|| usage.get("completion_tokens")),
            ),
            cache_read_tokens: json_u64(usage.get("cache_read_input_tokens")).max(json_u64(
                detail("prompt_tokens_details")
                    .or_else(|| detail("input_tokens_details"))
                    .and_then(|d| d.get("cached_tokens")),
            )),
            cache_write_tokens: json_u64(usage.get("cache_creation_input_tokens")),
            reasoning_tokens: json_u64(
                detail("completion_tokens_details")
                    .or_else(|| detail("output_tokens_details"))
                    .and_then(|d| d.get("reasoning_tokens")),
            ),
        },
        reported_cost_micros: reported_cost_micros(usage),
        has_usage: true,
        is_final,
    }
}

/// Extracts usage from a whole response body: a single JSON document, or
/// an SSE stream whose final chunks carry cumulative usage. Parsing is
/// per-chunk and read-only; streaming itself is untouched.
pub(crate) fn extract_response_usage(body: &[u8]) -> ResponseUsage {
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
            // Tail fragment of a truncated over-long line: still try to
            // salvage a trailing usage object from it.
            merged.merge(&usage_from_fragment(line.as_bytes()));
            continue;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(data) {
            merged.merge(&usage_from_json(&value));
        } else {
            merged.merge(&usage_from_fragment(data.as_bytes()));
        }
    }
    merged
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn usd_f64_to_micros(usd: f64) -> u64 {
    if usd.is_finite() && usd > 0.0 {
        (usd * 1_000_000.0).round() as u64
    } else {
        0
    }
}

/// State for the response pump: streams upstream chunks to the sandbox
/// without buffering the body, holding the grant's in-flight slot until
/// the stream ends, aborting promptly on grant cancellation, and retaining
/// a bounded scan *tail* (final SSE usage chunks live at the end) to price
/// the response once it completes, and parsing SSE usage incrementally
/// (`accumulated`) so early events (Anthropic `message_start` input/cache
/// counts) survive long streams that evict them from the tail.
struct ResponsePump {
    stream: Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    usage: Arc<GrantUsage>,
    provider: Provider,
    model: Option<String>,
    _in_flight: InFlightGuard,
    scan: Vec<u8>,
    line: Vec<u8>,
    accumulated: ResponseUsage,
    finished: bool,
    /// Set for a successful response on a billable route.
    estimate: Option<RequestEstimate>,
    /// Pre-charged estimate, refunded in `finish` before the real
    /// usage is charged so the two never stack.
    estimate_guard: Option<EstimateChargeGuard>,
    relayed_bytes: u64,
    truncation: TruncationState,
    /// The trace record of a billable call.
    record: Option<LlmRecord>,
    end: Option<StreamEnd>,
}

/// Why the response stream stopped; unset when the client dropped it.
#[derive(Debug, Clone, Copy)]
enum StreamEnd {
    Complete,
    Broken,
    Revoked,
}

/// Combined state of the former `saw_truncated_line` and
/// `in_truncated_line` bools: being inside a truncated line implies one
/// was seen, so the illegal `in && !saw` combination is unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TruncationState {
    Clean,
    SawTruncated,
    InTruncatedLine,
}

impl TruncationState {
    fn saw_truncated(self) -> bool {
        self != Self::Clean
    }

    fn in_truncated_line(self) -> bool {
        self == Self::InTruncatedLine
    }
}

impl ResponsePump {
    /// Slides an over-long SSE line buffer forward in bounded windows:
    /// extracts any `"usage"` object visible so far, flags `saw_truncated_line`
    /// (so cost is never marked authoritative), and retains a small overlap
    /// tail so a usage object straddling `MAX_SSE_LINE_BYTES` stays intact.
    fn truncate_line_buffer(&mut self) {
        self.truncation = TruncationState::InTruncatedLine;
        self.accumulated.merge(&usage_from_fragment(&self.line));
        let drain = self.line.len().saturating_sub(TRUNCATED_LINE_OVERLAP_BYTES);
        self.line.drain(..drain);
    }

    /// Feeds one upstream chunk through the incremental SSE usage parser:
    /// every complete `data:` line is priced into `accumulated` as it
    /// arrives, so usage survives even if the stream is cut short or the
    /// rolling tail later evicts it. Over-long lines are bounded regardless
    /// of chunk sizes and scanned via sliding windows.
    fn feed(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            let (piece, rest, saw_newline) = match chunk.iter().position(|b| *b == b'\n') {
                Some(pos) => match chunk.split_at_checked(pos.saturating_add(1)) {
                    Some((line_part, remainder)) => (line_part, remainder, true),
                    None => (chunk, &[][..], false),
                },
                None => (chunk, &[][..], false),
            };
            chunk = rest;

            let mut piece_rest = piece;
            while !piece_rest.is_empty() {
                let remaining_cap = MAX_SSE_LINE_BYTES.saturating_sub(self.line.len());
                if remaining_cap == 0 {
                    self.truncate_line_buffer();
                    continue;
                }
                let take = piece_rest.len().min(remaining_cap);
                let Some((head, tail)) = piece_rest.split_at_checked(take) else {
                    break;
                };
                self.line.extend_from_slice(head);
                piece_rest = tail;
                if !piece_rest.is_empty() {
                    self.truncate_line_buffer();
                }
            }

            if saw_newline {
                if self.truncation.in_truncated_line() {
                    self.truncation = TruncationState::SawTruncated;
                    self.accumulated.merge(&usage_from_fragment(&self.line));
                } else {
                    self.accumulated.merge(&usage_from_data_line(&self.line));
                    if let Some(record) = self.record.as_mut() {
                        record.observe_line(&self.line);
                    }
                }
                self.line.clear();
            }
        }
    }

    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        // Charge and record together, or neither once the grant is closed.
        let usage = Arc::clone(&self.usage);
        usage.settle(|| {
            let charged = self.charge();
            self.record.take().map(|record| {
                let (status, error) = self.outcome(record.http_status, &record);
                let mut record = record;
                if record.meta.id.is_none() || record.meta.finish_reason.is_none() {
                    record.meta.observe_body(&self.scan);
                }
                record.into_span(status, error, charged)
            })
        });
    }

    /// How the call ended, for its record.
    fn outcome(
        &self,
        http_status: Option<u16>,
        record: &LlmRecord,
    ) -> (SpanStatus, Option<&'static str>) {
        if http_status.is_some_and(|status| !(200..300).contains(&status)) {
            return (SpanStatus::Error, Some("provider returned an error status"));
        }
        match self.end {
            Some(StreamEnd::Complete) => (SpanStatus::Ok, None),
            Some(StreamEnd::Broken) => (SpanStatus::Error, Some("response stream failed")),
            // The client may hang up right after the last event.
            Some(StreamEnd::Revoked) | None if record.meta.finish_reason.is_some() => {
                (SpanStatus::Ok, None)
            }
            Some(StreamEnd::Revoked) | None => (
                SpanStatus::Cancelled,
                Some("response was not read to its end"),
            ),
        }
    }

    /// Replaces the pre-charged estimate with the real usage and returns what
    /// was charged.
    fn charge(&mut self) -> Charged {
        // Replace the pre-charged estimate with the real usage below.
        if let Some(guard) = self.estimate_guard.as_mut() {
            guard.refund();
        }
        if self.truncation.in_truncated_line() && !self.line.is_empty() {
            self.accumulated.merge(&usage_from_fragment(&self.line));
        }
        // Incremental usage first, then the tail scan as a fallback for
        // non-streamed JSON bodies (merge is per-field max, so a usage
        // sighting both ways is never double-counted).
        let mut response = self.accumulated;
        response.merge(&extract_response_usage(&self.scan));
        if !response.has_usage {
            let Some(estimate) = self.estimate else {
                return Charged::default();
            };
            let error_only = matches!(self.end, Some(StreamEnd::Complete))
                && !self.truncation.saw_truncated()
                && self.relayed_bytes <= u64::try_from(MAX_COST_SCAN_BYTES).unwrap_or(u64::MAX)
                && is_error_only_body(&self.scan);
            let tokens = if error_only {
                estimate.input_only_usage()
            } else {
                estimate.unreported_usage(self.relayed_bytes)
            };
            let micros = price_estimate_micros(self.provider, self.model.as_deref(), &tokens);
            self.usage.charge(self.provider, micros);
            self.usage.cost_unknown.store(true, Ordering::SeqCst);
            return Charged {
                tokens: tokens.into(),
                micros,
                estimated: true,
            };
        }
        add_saturating(&self.usage.input_tokens, response.tokens.input_tokens);
        add_saturating(&self.usage.output_tokens, response.tokens.output_tokens);
        add_saturating(
            &self.usage.cache_read_tokens,
            response.tokens.cache_read_tokens,
        );
        add_saturating(
            &self.usage.cache_write_tokens,
            response.tokens.cache_write_tokens,
        );
        add_saturating(
            &self.usage.reasoning_tokens,
            response.tokens.reasoning_tokens,
        );
        add_saturating(
            &self.usage.reported_cost_micros,
            response.reported_cost_micros.unwrap_or(0),
        );
        // OpenAI dialects report usage once, at the end. The others report
        // running totals, so a stream cut short needs its output estimated.
        let usage_is_final = match self.provider {
            Provider::OpenAi | Provider::OpenRouter | Provider::Bedrock => true,
            Provider::Anthropic | Provider::Google => response.is_final,
        };
        let mut billed = response.tokens;
        if !usage_is_final {
            billed.output_tokens = billed
                .output_tokens
                .max(estimate_tokens(self.relayed_bytes));
        }
        // Provider-reported USD wins; otherwise price from the table, and
        // an unpriced model at the fallback rate.
        let pricing = self.model.as_deref().and_then(pricing_for);
        let cost = match (response.reported_cost_micros, pricing) {
            (Some(reported), _) if reported > 0 => reported,
            (_, Some(pricing)) => price_usage_micros(self.provider, pricing, &billed),
            (Some(_), None) => 0,
            (None, None) => price_usage_micros(self.provider, FALLBACK_PRICING, &billed),
        };
        self.usage.charge(self.provider, cost);
        // A dropped over-long line means even salvaged usage may be
        // incomplete, so the total is not authoritative either.
        let unpriced = response.reported_cost_micros.is_none() && pricing.is_none();
        let estimated = !usage_is_final || unpriced || self.truncation.saw_truncated();
        if estimated {
            self.usage.cost_unknown.store(true, Ordering::SeqCst);
        }
        Charged {
            tokens: billed.into(),
            micros: cost,
            estimated,
        }
    }
}

fn price_estimate_micros(provider: Provider, model: Option<&str>, tokens: &TokenUsage) -> u64 {
    let pricing = model.and_then(pricing_for).unwrap_or(FALLBACK_PRICING);
    price_usage_micros(provider, pricing, tokens)
}

/// Micro-USD charge for an estimate: the model price (or fallback rate)
/// applied to the estimated usage after `relayed_bytes` of response.
pub(crate) fn estimate_charge_micros(
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) -> u64 {
    let tokens = estimate.unreported_usage(relayed_bytes);
    price_estimate_micros(provider, model, &tokens)
}

pub(crate) fn charge_unreported(
    usage: &GrantUsage,
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) {
    usage.charge(
        provider,
        estimate_charge_micros(provider, model, estimate, relayed_bytes),
    );
    usage.cost_unknown.store(true, Ordering::SeqCst);
}

// Each argument is a distinct input of the one pump.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pump_body(
    upstream: reqwest::Response,
    usage: Arc<GrantUsage>,
    provider: Provider,
    model: Option<String>,
    estimate: Option<RequestEstimate>,
    estimate_guard: Option<EstimateChargeGuard>,
    in_flight: InFlightGuard,
    record: Option<LlmRecord>,
) -> Body {
    let initial = ResponsePump {
        stream: Box::pin(upstream.bytes_stream()),
        usage,
        provider,
        model,
        _in_flight: in_flight,
        scan: Vec::new(),
        line: Vec::new(),
        accumulated: ResponseUsage::default(),
        finished: false,
        estimate,
        estimate_guard,
        relayed_bytes: 0,
        truncation: TruncationState::Clean,
        record,
        end: None,
    };
    let stream = futures_util::stream::unfold(initial, |mut pump| async move {
        if pump.finished {
            return None;
        }
        tokio::select! {
            () = pump.usage.cancel.cancelled() => {
                pump.end = Some(StreamEnd::Revoked);
                pump.finish();
                None
            }
            timed = tokio::time::timeout(STREAM_IDLE_TIMEOUT, pump.stream.next()) => match timed {
                Ok(Some(Ok(chunk))) => {
                    // Price SSE usage incrementally as chunks arrive, and
                    // retain a rolling tail: usage is reported in final
                    // chunks, however long the stream runs.
                    pump.feed(&chunk);
                    pump.relayed_bytes = pump
                        .relayed_bytes
                        .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                    pump.scan.extend_from_slice(&chunk);
                    if pump.scan.len() > MAX_COST_SCAN_BYTES {
                        let drain = pump.scan.len() - MAX_COST_SCAN_BYTES;
                        pump.scan.drain(..drain);
                    }
                    Some((Ok(chunk), pump))
                }
                Ok(Some(Err(err))) => {
                    pump.end = Some(StreamEnd::Broken);
                    pump.finish();
                    Some((Err(std::io::Error::other(err)), pump))
                }
                Ok(None) => {
                    pump.end = Some(StreamEnd::Complete);
                    pump.finish();
                    None
                }
                Err(_elapsed) => {
                    pump.end = Some(StreamEnd::Broken);
                    pump.finish();
                    Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream response stream idle timeout",
                        )),
                        pump,
                    ))
                }
            },
        }
    });
    Body::from_stream(stream)
}

/// Dropping the pump (client disconnect before EOF, grant revocation,
/// stream teardown) flushes whatever usage was already seen: without
/// this, closing the sandbox socket right after the last SSE chunk
/// would record zero tokens/cost for a fully-billed response.
impl Drop for ResponsePump {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Reconciles the proxy's tracked cost with `omp`'s self-reported cost
/// into the task's recorded `cost_usd`. The proxy is the source of truth:
/// it charges every billable response, by estimate when usage or price is
/// unknown, and the result is at least that floor. `omp`'s figure (spoofable
/// by a compromised agent's stdout) may only raise it, never lower it, and
/// stands alone only when the proxy relayed nothing that costs money.
#[must_use]
pub fn reconcile_task_cost(
    snapshot: &GrantUsageSnapshot,
    omp_reported: Option<CostUsd>,
) -> Option<CostUsd> {
    if snapshot.known_cost_usd > CostUsd::ZERO {
        Some(
            snapshot
                .known_cost_usd
                .max(omp_reported.unwrap_or(CostUsd::ZERO)),
        )
    } else {
        omp_reported
    }
}

/// Per-model pricing in micro-USD per million tokens. Cache-write rates
/// follow each provider's convention (Anthropic 5-minute cache writes bill
/// at 1.25x input; OpenAI/Google cache writes bill at the input rate).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ModelPricing {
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

/// Rate for models missing from [`PRICING_TABLE`]: Claude Opus 4 list price
/// ($15/$75 per `MTok`), above every table entry so that an unpriced model
/// exhausts its budget early rather than never.
const FALLBACK_PRICING: ModelPricing = price(15_000_000, 75_000_000, 1_500_000, 18_750_000);

/// List-price table used to price token usage the provider did not already
/// price itself (only `OpenRouter` reports USD). **Drifts**: providers change
/// prices and add models — review against provider pricing pages when
/// adding models; unpriced models are charged at [`FALLBACK_PRICING`]
/// (flagged via `GrantUsageSnapshot::cost_authoritative`).
/// Keys match the id after any provider prefix (`anthropic/claude-…`,
/// `models/gemini-…` are normalized before lookup).
const PRICING_TABLE: &[(&str, ModelPricing)] = &[
    // Anthropic (USD/MTok: $3/$15 Sonnet, $5/$25 Opus, $1/$5 Haiku).
    (
        "claude-sonnet-4-5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-sonnet-4.5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-opus-4-5",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "claude-opus-4.5",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "claude-haiku-4-5",
        price(1_000_000, 5_000_000, 100_000, 1_250_000),
    ),
    (
        "claude-haiku-4.5",
        price(1_000_000, 5_000_000, 100_000, 1_250_000),
    ),
    // OpenAI ($1.75/$14 GPT-5.2, $0.25/$2 mini, $2.50/$10 4o, $0.15/$0.60 4o-mini).
    ("gpt-5.2", price(1_750_000, 14_000_000, 175_000, 1_750_000)),
    ("gpt-5-mini", price(250_000, 2_000_000, 25_000, 250_000)),
    ("gpt-4o", price(2_500_000, 10_000_000, 1_250_000, 2_500_000)),
    ("gpt-4o-mini", price(150_000, 600_000, 75_000, 150_000)),
    // Google ($0.30/$2.50 Flash, $1.25/$10 Pro, $0.10/$0.40 2.0 Flash).
    (
        "gemini-2.5-flash",
        price(300_000, 2_500_000, 30_000, 300_000),
    ),
    (
        "gemini-2.5-pro",
        price(1_250_000, 10_000_000, 125_000, 1_250_000),
    ),
    ("gemini-2.0-flash", price(100_000, 400_000, 25_000, 100_000)),
    // Bedrock (same list prices as direct Anthropic for Claude;
    // Nova: pro $0.80/$3.20, lite $0.06/$0.24, micro $0.035/$0.14).
    (
        "anthropic.claude-sonnet-4-5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "anthropic.claude-opus-4-5",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "anthropic.claude-haiku-4-5",
        price(1_000_000, 5_000_000, 100_000, 1_250_000),
    ),
    (
        "amazon.nova-pro-v1:0",
        price(800_000, 3_200_000, 800_000, 800_000),
    ),
    (
        "amazon.nova-lite-v1:0",
        price(60_000, 240_000, 60_000, 60_000),
    ),
    (
        "amazon.nova-micro-v1:0",
        price(35_000, 140_000, 35_000, 35_000),
    ),
];

/// Strips a trailing dated-snapshot suffix (`-20250929`, `-2025-09-29`)
/// so dated pins price like their base model.
fn strip_date_suffix(model: &str) -> &str {
    // `-YYYY-MM-DD` (11 chars incl. the leading dash). `get`, not
    // `split_at`: a multibyte char straddling the cut is not a char
    // boundary and `split_at` would panic on untrusted model ids.
    if model.len() > 11
        && let Some((base, suffix)) = model.split_at_checked(model.len() - 11)
    {
        let bytes = suffix.as_bytes();
        let dashed = bytes.first() == Some(&b'-')
            && bytes.get(5) == Some(&b'-')
            && bytes.get(8) == Some(&b'-');
        let numeric = [1, 2, 3, 4, 6, 7, 9, 10]
            .iter()
            .all(|i| bytes.get(*i).is_some_and(u8::is_ascii_digit));
        if dashed && numeric {
            return base;
        }
    }
    // `-YYYYMMDD`.
    if let Some((base, suffix)) = model.rsplit_once('-')
        && suffix.len() == 8
        && suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return base;
    }
    model
}

/// Geography prefixes Bedrock puts on cross-Region inference profile ids
/// (`us.anthropic.claude-…`).
const BEDROCK_GEO_PREFIXES: &[&str] = &[
    "global.", "us.", "us-gov.", "eu.", "apac.", "jp.", "au.", "ca.", "in.",
];

fn strip_bedrock_geo_prefix(model: &str) -> &str {
    BEDROCK_GEO_PREFIXES
        .iter()
        .find_map(|prefix| model.strip_prefix(prefix))
        .unwrap_or(model)
}

/// Strips Bedrock's trailing `-vN:M` model version.
fn strip_bedrock_version(model: &str) -> &str {
    let is_number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match model.rsplit_once("-v") {
        Some((base, version))
            if version
                .split_once(':')
                .is_some_and(|(major, minor)| is_number(major) && is_number(minor)) =>
        {
            base
        }
        Some(_) | None => model,
    }
}

/// Table pricing for a request model id, tolerating provider prefixes
/// (`openrouter/anthropic/claude-sonnet-4.5`, `models/gemini-2.5-flash`),
/// dated snapshot suffixes (`claude-sonnet-4-5-20250929`), and Bedrock's
/// geography prefix and version suffix
/// (`us.anthropic.claude-sonnet-4-5-20250929-v1:0`).
pub(crate) fn pricing_for(model: &str) -> Option<ModelPricing> {
    let normalized = model.trim().to_ascii_lowercase();
    let id = normalized
        .rsplit_once('/')
        .map_or(normalized.as_str(), |(_, id)| id);
    let id = strip_bedrock_geo_prefix(id);
    let lookup = |id: &str| {
        PRICING_TABLE
            .iter()
            .find_map(|(key, pricing)| (*key == id).then_some(*pricing))
    };
    // Exact id first: Nova's table keys carry their version, so another
    // Nova version stays unpriced rather than borrowing v1 rates.
    lookup(id).or_else(|| lookup(strip_date_suffix(strip_bedrock_version(id))))
}

/// Prices one response's token usage in micro-USD, honouring each
/// provider's cache accounting: Anthropic reports uncached input apart
/// from cache tokens; OpenAI/Google input counts include the cached
/// subset, and Google bills thought tokens as output on top of candidates.
pub(crate) fn price_usage_micros(
    provider: Provider,
    pricing: ModelPricing,
    usage: &TokenUsage,
) -> u64 {
    let bill = |tokens: u64, per_mtok_micros: u64| -> u64 {
        u64::try_from(u128::from(tokens) * u128::from(per_mtok_micros) / 1_000_000)
            .unwrap_or(u64::MAX)
    };
    let (uncached_input, billable_output) = match provider {
        Provider::Anthropic => (usage.input_tokens, usage.output_tokens),
        Provider::OpenAi | Provider::OpenRouter | Provider::Bedrock => (
            // Bedrock's OpenAI-compatible usage mirrors OpenAI's
            // (prompt tokens include the cached subset).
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

#[cfg(test)]
mod tests {
    use super::super::provider::Provider;
    use super::{extract_response_usage, strip_date_suffix, usd_f64_to_micros};

    #[test]
    fn strip_date_suffix_never_panics_on_multibyte_input() {
        // Multibyte chars straddling the 11-byte cut are not a char
        // boundary; the suffix must pass through unchanged.
        assert_eq!(strip_date_suffix("éééééé"), "éééééé");
        assert_eq!(strip_date_suffix("model-é-20250929"), "model-é");
    }

    #[test]
    fn usd_f64_to_micros_rounds_without_truncation_drift() {
        assert_eq!(usd_f64_to_micros(0.29), 290_000);
        assert_eq!(usd_f64_to_micros(0.000_001), 1);
        assert_eq!(usd_f64_to_micros(0.0), 0);
        assert_eq!(usd_f64_to_micros(-0.5), 0);
        assert_eq!(usd_f64_to_micros(f64::NAN), 0);
        assert_eq!(usd_f64_to_micros(f64::INFINITY), 0);
        assert_eq!(usd_f64_to_micros(f64::MAX), u64::MAX);
    }

    #[test]
    fn byok_cost_includes_upstream_inference_cost() {
        let with_upstream = extract_response_usage(
            br#"{"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.01,"is_byok":true,"cost_details":{"upstream_inference_cost":0.05}}}"#,
        );
        assert_eq!(with_upstream.reported_cost_micros, Some(60_000));
        let without_upstream = extract_response_usage(
            br#"{"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.01,"is_byok":true}}"#,
        );
        assert_eq!(without_upstream.reported_cost_micros, None);
    }

    #[test]
    fn fragment_usage_ignores_cost_and_is_not_final() {
        // A truncated line is not a well-formed `data:` line, so usage is
        // salvaged by the fragment scan: tokens count, but a `cost` echo
        // must not be charged and the usage must not be final.
        let salvaged = extract_response_usage(
            br#"garbage {"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":99.0}}"#,
        );
        assert_eq!(salvaged.tokens.input_tokens, 10);
        assert_eq!(salvaged.tokens.output_tokens, 5);
        assert_eq!(salvaged.reported_cost_micros, None);
        assert!(!salvaged.is_final);
    }

    #[test]
    fn provider_idx_matches_all_array() {
        for (i, &provider) in Provider::ALL.iter().enumerate() {
            assert_eq!(provider.idx(), i);
        }
    }
}
