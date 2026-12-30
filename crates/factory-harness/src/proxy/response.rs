use axum::body::{Body, Bytes};
use factory_core::model::CostUsd;
use futures_util::StreamExt as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::billing::{RequestEstimate, estimate_tokens, is_error_only_body};
use super::pricing::{
    FALLBACK_PRICING, PricingTable, price_usage_micros_with_1h, usd_f64_to_micros,
};
use super::provider::Provider;
use super::trace::{Charged, LlmRecord};
use super::usage::{
    EstimateChargeGuard, GrantUsage, GrantUsageSnapshot, InFlightGuard, TokenUsage, add_saturating,
};
use factory_core::trace::SpanStatus;

#[cfg(test)]
pub(crate) use super::pricing::{price_usage_micros, pricing_for};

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
    /// Subset of `tokens.cache_write_tokens` written with Anthropic's 1-hour
    /// TTL (billed at 2x input instead of the 1.25x 5-minute rate).
    pub(crate) cache_write_1h_tokens: u64,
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
        self.cache_write_1h_tokens = self.cache_write_1h_tokens.max(other.cache_write_1h_tokens);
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
        // A response missing `candidatesTokenCount` (e.g. partial chunk or
        // field-masked response) must never settle as final with 0 output.
        let has_candidates_tokens = meta
            .get("candidatesTokenCount")
            .is_some_and(serde_json::Value::is_u64);
        let finished = value
            .get("candidates")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|candidates| {
                candidates.iter().any(|c| {
                    c.get("finishReason")
                        .is_some_and(serde_json::Value::is_string)
                })
            });
        return ResponseUsage {
            tokens: TokenUsage {
                input_tokens: json_u64(meta.get("promptTokenCount")),
                output_tokens: json_u64(meta.get("candidatesTokenCount")),
                cache_read_tokens: json_u64(meta.get("cachedContentTokenCount")),
                cache_write_tokens: 0,
                reasoning_tokens: json_u64(meta.get("thoughtsTokenCount")),
            },
            cache_write_1h_tokens: 0,
            reported_cost_micros: None,
            has_usage: true,
            is_final: has_candidates_tokens && finished,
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
    let cache_creation = detail("cache_creation");
    let standard_writes = json_u64(cache_creation.and_then(|c| c.get("ephemeral_5m_input_tokens")));
    let hourly_writes = json_u64(cache_creation.and_then(|c| c.get("ephemeral_1h_input_tokens")));
    let cache_write_tokens = json_u64(usage.get("cache_creation_input_tokens"))
        .max(standard_writes.saturating_add(hourly_writes));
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
            cache_write_tokens,
            reasoning_tokens: json_u64(
                detail("completion_tokens_details")
                    .or_else(|| detail("output_tokens_details"))
                    .and_then(|d| d.get("reasoning_tokens")),
            ),
        },
        cache_write_1h_tokens: hourly_writes,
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
    pricing: Arc<PricingTable>,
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
            let micros = price_estimate_micros(
                &self.pricing,
                Some(&self.usage),
                self.provider,
                self.model.as_deref(),
                &tokens,
            );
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
        // Honour `response.is_final` for every provider: a truncated SSE
        // fragment, Anthropic `message_start`, or incomplete Google chunk
        // must never replace the request estimate with partial counts.
        let usage_is_final = response.is_final;
        let mut billed = response.tokens;
        let estimate_tokens_floor = (!usage_is_final).then(|| {
            self.estimate
                .map(|estimate| estimate.unreported_usage(self.relayed_bytes))
        });
        if !usage_is_final {
            match estimate_tokens_floor.flatten() {
                Some(est) => {
                    billed.input_tokens = billed.input_tokens.max(est.input_tokens);
                    billed.output_tokens = billed.output_tokens.max(est.output_tokens);
                }
                None => {
                    billed.output_tokens = billed
                        .output_tokens
                        .max(estimate_tokens(self.relayed_bytes));
                }
            }
        }
        // Provider-reported USD wins only for final usage; otherwise price
        // from the table, and an unpriced model at the fallback rate.
        let (mut cost, unpriced) = self.price_reported_or_table(
            response.reported_cost_micros.filter(|_| usage_is_final),
            &billed,
            response.cache_write_1h_tokens,
        );
        if let Some(Some(est_tokens)) = estimate_tokens_floor {
            let est_cost = price_estimate_micros(
                &self.pricing,
                Some(&self.usage),
                self.provider,
                self.model.as_deref(),
                &est_tokens,
            );
            cost = cost.max(est_cost);
        }
        self.usage.charge(self.provider, cost);
        // A dropped over-long line means even salvaged usage may be
        // incomplete, so the total is not authoritative either.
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

    fn price_reported_or_table(
        &self,
        reported_cost: Option<u64>,
        billed: &TokenUsage,
        cache_write_1h_tokens: u64,
    ) -> (u64, bool) {
        let pricing = self
            .model
            .as_deref()
            .and_then(|model| self.pricing.pricing_for(model));
        let cost = match (reported_cost, pricing) {
            (Some(reported), _) if reported > 0 => reported,
            (_, Some(pricing)) => {
                price_usage_micros_with_1h(self.provider, pricing, billed, cache_write_1h_tokens)
            }
            (Some(_), None) => 0,
            (None, None) => {
                self.usage
                    .warn_fallback_pricing_once(self.provider, self.model.as_deref());
                price_usage_micros_with_1h(
                    self.provider,
                    FALLBACK_PRICING,
                    billed,
                    cache_write_1h_tokens,
                )
            }
        };
        (cost, reported_cost.is_none() && pricing.is_none())
    }
}

fn price_estimate_micros(
    table: &PricingTable,
    usage: Option<&GrantUsage>,
    provider: Provider,
    model: Option<&str>,
    tokens: &TokenUsage,
) -> u64 {
    let pricing = if let Some(pricing) = model.and_then(|m| table.pricing_for(m)) {
        pricing
    } else {
        if let Some(usage) = usage {
            usage.warn_fallback_pricing_once(provider, model);
        }
        FALLBACK_PRICING
    };
    price_usage_micros_with_1h(provider, pricing, tokens, 0)
}

/// Micro-USD charge for an estimate: the model price (or fallback rate)
/// applied to the estimated usage after `relayed_bytes` of response.
pub(crate) fn estimate_charge_micros(
    table: &PricingTable,
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) -> u64 {
    let tokens = estimate.unreported_usage(relayed_bytes);
    price_estimate_micros(table, None, provider, model, &tokens)
}

pub(crate) fn charge_unreported(
    table: &PricingTable,
    usage: &GrantUsage,
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) {
    let tokens = estimate.unreported_usage(relayed_bytes);
    usage.charge(
        provider,
        price_estimate_micros(table, Some(usage), provider, model, &tokens),
    );
    usage.cost_unknown.store(true, Ordering::SeqCst);
}

// Each argument is a distinct input of the one pump.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pump_body(
    upstream: reqwest::Response,
    usage: Arc<GrantUsage>,
    pricing: Arc<PricingTable>,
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
        pricing,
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

#[cfg(test)]
mod tests {
    use super::super::pricing::{strip_date_suffix, usd_f64_to_micros};
    use super::super::provider::Provider;
    use super::extract_response_usage;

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
    fn google_usage_metadata_without_candidates_token_count_is_not_final() {
        let masked = extract_response_usage(
            br#"{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100}}"#,
        );
        assert!(masked.has_usage);
        assert_eq!(masked.tokens.input_tokens, 100);
        assert_eq!(masked.tokens.output_tokens, 0);
        assert!(!masked.is_final);

        let complete = extract_response_usage(
            br#"{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":40}}"#,
        );
        assert!(complete.has_usage);
        assert_eq!(complete.tokens.output_tokens, 40);
        assert!(complete.is_final);
    }

    #[test]
    fn provider_idx_matches_all_array() {
        for (i, &provider) in Provider::ALL.iter().enumerate() {
            assert_eq!(provider.idx(), i);
        }
    }
}
