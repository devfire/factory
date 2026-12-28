use axum::body::{Body, Bytes};
use factory_core::model::CostUsd;
use futures_util::StreamExt as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::billing::{RequestEstimate, estimate_tokens};
use super::provider::Provider;
use super::usage::{GrantUsage, GrantUsageSnapshot, InFlightGuard, TokenUsage, add_saturating};

/// Cap on response bytes retained (rolling tail) for usage/cost extraction.
/// Final SSE usage chunks live at the end; streaming is never buffered whole.
const MAX_COST_SCAN_BYTES: usize = 512 * 1024;
/// Cap on one buffered SSE line while parsing usage incrementally: a
/// longer line is scanned in bounded windows and flags `cost_unknown`.
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
/// Overlap retained when sliding a truncated SSE line window so a trailing
/// `"usage":{...}` object straddling `MAX_SSE_LINE_BYTES` stays intact.
const TRUNCATED_LINE_OVERLAP_BYTES: usize = 4 * 1024;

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
fn usage_from_fragment(fragment: &[u8]) -> ResponseUsage {
    let mut merged = scan_fragment_key(fragment, b"\"usage\"", "usage", USAGE_FIELDS);
    merged.merge(&scan_fragment_key(
        fragment,
        b"\"usageMetadata\"",
        "usageMetadata",
        USAGE_METADATA_FIELDS,
    ));
    // A fragment scan cannot establish JSON depth.  Text echoed by a model or
    // provider can contain a convincing usage object, so never trust a cost
    // found this way. Token counts remain useful for a conservative estimate.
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
    serde_json::from_str::<serde_json::Value>(data)
        .map(|value| {
            let mut usage = usage_from_json(&value);
            if value
                .get("choices")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|choices| {
                    !choices.is_empty()
                        && choices.iter().any(|choice| {
                            choice
                                .get("finish_reason")
                                .is_none_or(serde_json::Value::is_null)
                        })
                })
            {
                usage.is_final = false;
                usage.reported_cost_micros = None;
            }
            usage
        })
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ResponseUsage {
    pub(crate) tokens: TokenUsage,
    /// Provider-reported USD; `Some(0)` is a free response.
    pub(crate) reported_cost_micros: Option<u64>,
    pub(crate) has_usage: bool,
    /// The counts are the response's last word, not a running total.
    is_final: bool,
    has_input: bool,
    has_output: bool,
    input_only: bool,
    cache_write_1h: u64,
    premium: bool,
}

impl ResponseUsage {
    fn complete(self, provider: Provider, truncated: bool) -> bool {
        self.is_final
            && !truncated
            && (self.has_input && (self.has_output || self.input_only)
                || provider == Provider::OpenRouter && self.reported_cost_micros.is_some())
    }

    fn price(self, provider: Provider, rates: ModelPricing, tokens: &TokenUsage) -> u64 {
        let mut ordinary = *tokens;
        ordinary.cache_write_tokens = ordinary
            .cache_write_tokens
            .saturating_sub(self.cache_write_1h);
        let measured = price_usage_micros(provider, rates, &ordinary)
            .saturating_add(bill(self.cache_write_1h, rates.cache_write_1h));
        if self.premium {
            // An unexpected premium tier has no reliable base-rate quote.
            measured.max(price_usage_micros(provider, FALLBACK_PRICING, tokens))
        } else {
            measured
        }
    }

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
        self.has_input |= other.has_input;
        self.has_output |= other.has_output;
        self.input_only |= other.input_only;
        self.cache_write_1h = self.cache_write_1h.max(other.cache_write_1h);
        self.premium |= other.premium;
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
    if let Some(meta) = value
        .get("usageMetadata")
        .filter(|v| is_non_empty_object(v))
    {
        let has_candidate_count = meta
            .get("candidatesTokenCount")
            .is_some_and(serde_json::Value::is_u64);
        return ResponseUsage {
            tokens: TokenUsage {
                input_tokens: json_u64(meta.get("promptTokenCount")),
                output_tokens: json_u64(meta.get("candidatesTokenCount")),
                cache_read_tokens: json_u64(meta.get("cachedContentTokenCount")),
                cache_write_tokens: 0,
                reasoning_tokens: json_u64(meta.get("thoughtsTokenCount")),
            },
            reported_cost_micros: None,
            cache_write_1h: 0,
            premium: false,
            has_usage: true,
            has_input: meta
                .get("promptTokenCount")
                .is_some_and(serde_json::Value::is_u64),
            has_output: has_candidate_count,
            input_only: false,
            // Every streamed chunk counts so far; the one that finishes a
            // candidate has the totals. A blocked prompt has no candidates.
            is_final: has_candidate_count
                && value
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
    let Some((usage, message_start)) = value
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
        .map(|usage| (usage, false))
        // Anthropic `message_start`: input is known, output has only begun.
        .or_else(|| {
            value
                .get("message")
                .and_then(|m| m.get("usage"))
                .filter(|v| is_non_empty_object(v))
                .map(|usage| (usage, true))
        })
    else {
        return ResponseUsage::default();
    };
    let detail = |key: &str| usage.get(key);
    let has_input = usage
        .get("input_tokens")
        .or_else(|| usage.get("prompt_tokens"))
        .is_some_and(serde_json::Value::is_u64);
    let has_output = usage
        .get("output_tokens")
        .or_else(|| usage.get("completion_tokens"))
        .is_some_and(serde_json::Value::is_u64);
    let input_only = value.get("object").and_then(serde_json::Value::as_str) == Some("list")
        && value
            .get("data")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|items| {
                !items.is_empty()
                    && items.iter().all(|item| {
                        item.get("object").and_then(serde_json::Value::as_str) == Some("embedding")
                    })
            })
        && usage
            .get("total_tokens")
            .is_some_and(serde_json::Value::is_u64);
    let event = value.get("type").and_then(serde_json::Value::as_str);
    let terminal_event = event.is_none_or(|kind| {
        matches!(
            kind,
            "message"
                | "message_delta"
                | "response.completed"
                | "response.incomplete"
                | "response.failed"
        )
    });
    let reported_cost = reported_cost_micros(usage);
    let is_final = !message_start
        && terminal_event
        && ((has_input && (has_output || input_only))
            || (event == Some("message_delta") && has_output)
            || reported_cost.is_some());
    let cache_write_1h = json_u64(usage.pointer("/cache_creation/ephemeral_1h_input_tokens"));
    let cache_write_5m = json_u64(usage.pointer("/cache_creation/ephemeral_5m_input_tokens"));
    let tier = usage
        .get("service_tier")
        .or_else(|| value.get("service_tier"))
        .or_else(|| value.pointer("/response/service_tier"))
        .and_then(serde_json::Value::as_str);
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
            cache_write_tokens: json_u64(usage.get("cache_creation_input_tokens"))
                .max(cache_write_1h.saturating_add(cache_write_5m)),
            reasoning_tokens: json_u64(
                detail("completion_tokens_details")
                    .or_else(|| detail("output_tokens_details"))
                    .and_then(|d| d.get("reasoning_tokens")),
            ),
        },
        cache_write_1h,
        premium: matches!(tier, Some("priority" | "fast" | "premium")),
        reported_cost_micros: is_final.then_some(reported_cost).flatten(),
        has_usage: true,
        is_final,
        has_input,
        has_output,
        input_only,
    }
}

fn reported_cost_micros(usage: &serde_json::Value) -> Option<u64> {
    let cost = usage
        .get("cost")
        .or_else(|| usage.get("total_cost"))
        .and_then(serde_json::Value::as_f64)
        .filter(|amount| *amount >= 0.0)
        .map(usd_f64_to_micros);
    if usage.get("is_byok") == Some(&serde_json::Value::Bool(true)) {
        let upstream = usage
            .get("cost_details")
            .and_then(|details| details.get("upstream_inference_cost"))
            .and_then(serde_json::Value::as_f64)
            .filter(|amount| *amount >= 0.0)
            .map(usd_f64_to_micros)?;
        return Some(cost.unwrap_or_default().saturating_add(upstream));
    }
    cost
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
        if serde_json::from_str::<serde_json::Value>(data).is_ok() {
            merged.merge(&usage_from_data_line(line.as_bytes()));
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
    relayed_bytes: u64,
    truncation: TruncationState,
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
        if self.truncation.in_truncated_line() && !self.line.is_empty() {
            self.accumulated.merge(&usage_from_fragment(&self.line));
        }
        // Incremental usage first, then the tail scan as a fallback for
        // non-streamed JSON bodies (merge is per-field max, so a usage
        // sighting both ways is never double-counted).
        let mut response = self.accumulated;
        response.merge(&extract_response_usage(&self.scan));
        let complete = response.complete(self.provider, self.truncation.saw_truncated());
        if self.provider != Provider::OpenRouter || self.truncation.saw_truncated() || !complete {
            response.reported_cost_micros = None;
        }
        if !response.has_usage {
            if let Some(estimate) = self.estimate {
                charge_unreported(
                    &self.usage,
                    self.provider,
                    self.model.as_deref(),
                    estimate,
                    self.relayed_bytes,
                );
            }
            return;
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
        let model = self.model.as_deref();
        let pricing = model.and_then(pricing_for);
        let unpriced = response.reported_cost_micros.is_none() && pricing.is_none();
        let cost = response.reported_cost_micros.unwrap_or_else(|| {
            let rates = pricing.unwrap_or_else(|| fallback(&self.usage, self.provider, model));
            let mut billed = response.tokens;
            if !complete {
                billed.output_tokens = billed
                    .output_tokens
                    .max(estimate_tokens(self.relayed_bytes));
            }
            let measured = response.price(self.provider, rates, &billed);
            if !complete && let Some(estimate) = self.estimate {
                let floor = estimate.unreported_usage(self.relayed_bytes);
                return measured.max(price_usage_micros(self.provider, rates, &floor));
            }
            measured
        });
        self.usage.charge(self.provider, cost);
        if !complete || unpriced || response.premium {
            self.usage.cost_unknown.store(true, Ordering::SeqCst);
        }
    }
}

fn fallback(usage: &GrantUsage, provider: Provider, model: Option<&str>) -> ModelPricing {
    if !usage.fallback_warned.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            provider = provider.segment(),
            model = model.unwrap_or("unknown"),
            "using conservative fallback pricing for unpriced model"
        );
    }
    FALLBACK_PRICING
}

/// Charges a billable response that reported no usage at its estimated cost,
/// so unknown spend still counts against the budget.
pub(crate) fn charge_unreported(
    usage: &GrantUsage,
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) {
    let pricing = model
        .and_then(pricing_for)
        .unwrap_or_else(|| fallback(usage, provider, model));
    let tokens = estimate.unreported_usage(relayed_bytes);
    usage.charge(provider, price_usage_micros(provider, pricing, &tokens));
    usage.cost_unknown.store(true, Ordering::SeqCst);
}

pub(crate) fn pump_body(
    upstream: reqwest::Response,
    usage: Arc<GrantUsage>,
    provider: Provider,
    model: Option<String>,
    estimate: Option<RequestEstimate>,
    in_flight: InFlightGuard,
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
        relayed_bytes: 0,
        truncation: TruncationState::Clean,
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
    cache_write_1h: u64,
}

const fn price(input: u64, output: u64, cache_read: u64, cache_write: u64) -> ModelPricing {
    ModelPricing {
        input,
        output,
        cache_read,
        cache_write,
        cache_write_1h: input.saturating_mul(2),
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
    // Anthropic standard rates: https://platform.claude.com/docs/en/about-claude/pricing
    (
        "claude-sonnet-4-5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-sonnet-4.5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-sonnet-4-6",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-sonnet-4.6",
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
        "claude-opus-4-6",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "claude-opus-4.6",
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
    ("gpt-5.4-mini", price(750_000, 4_500_000, 75_000, 750_000)),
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
    pricing_with_overrides(model, std::env::var("FACTORY_PRICING_JSON").ok().as_deref())
}

pub(super) fn pricing_with_overrides(model: &str, raw: Option<&str>) -> Option<ModelPricing> {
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
    let base = strip_date_suffix(strip_bedrock_version(id));
    let overrides = raw.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let custom = |key: &str| {
        let row = overrides.as_ref()?.get(key)?;
        let input = row.get("input")?.as_u64()?;
        let rate = |name: &str, default| {
            row.get(name)
                .map_or(Some(default), serde_json::Value::as_u64)
        };
        Some(ModelPricing {
            input,
            output: row.get("output")?.as_u64()?,
            cache_read: rate("cache_read", input)?,
            cache_write: rate("cache_write", input)?,
            cache_write_1h: rate("cache_write_1h", input.saturating_mul(2))?,
        })
    };
    custom(&normalized)
        .or_else(|| custom(id))
        .or_else(|| custom(base))
        .or_else(|| lookup(id))
        .or_else(|| lookup(base))
}

fn bill(tokens: u64, per_mtok_micros: u64) -> u64 {
    u64::try_from(u128::from(tokens) * u128::from(per_mtok_micros) / 1_000_000).unwrap_or(u64::MAX)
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
    fn only_complete_usage_is_authoritative() {
        for body in [
            br#"{"usage":{"input_tokens":1}}"#.as_slice(),
            br#"{"usage":{"input_tokens":1,"output_tokens":"bad"}}"#.as_slice(),
            br#"{"type":"response.in_progress","response":{"usage":{"input_tokens":1,"output_tokens":2}}}"#.as_slice(),
        ] {
            assert!(!extract_response_usage(body).complete(Provider::OpenAi, false));
        }
        let complete = extract_response_usage(br#"{"usage":{"input_tokens":1,"output_tokens":2}}"#);
        assert!(complete.complete(Provider::OpenAi, false));
        assert!(!complete.complete(Provider::OpenAi, true));
        let streaming = extract_response_usage(b"data: {\"choices\":[{\"finish_reason\":null}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2,\"cost\":0.01}}\n\n");
        assert!(!streaming.complete(Provider::OpenRouter, false));
        assert_eq!(streaming.reported_cost_micros, None);
        let final_chunk = extract_response_usage(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2,\"cost\":0.01}}\n\n");
        assert!(final_chunk.complete(Provider::OpenRouter, false));
        let embedding = extract_response_usage(br#"{"object":"list","data":[{"object":"embedding"}],"usage":{"prompt_tokens":4,"total_tokens":4}}"#);
        assert!(embedding.complete(Provider::OpenAi, false));
        let cost = extract_response_usage(br#"{"usage":{"cost":0.01}}"#);
        assert!(cost.complete(Provider::OpenRouter, false));
        assert!(!cost.complete(Provider::OpenAi, false));
        let anthropic = extract_response_usage(b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n\n");
        assert!(anthropic.complete(Provider::Anthropic, false));
        let message = extract_response_usage(
            br#"{"type":"message","usage":{"input_tokens":10,"output_tokens":2}}"#,
        );
        assert!(message.complete(Provider::Anthropic, false));
        let partial = extract_response_usage(
            b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n\n",
        );
        assert!(!partial.complete(Provider::Anthropic, false));
        let google = extract_response_usage(br#"{"usageMetadata":{"candidatesTokenCount":2}}"#);
        assert!(!google.complete(Provider::Google, false));
    }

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
    fn provider_idx_matches_all_array() {
        for (i, &provider) in Provider::ALL.iter().enumerate() {
            assert_eq!(provider.idx(), i);
        }
    }
}
