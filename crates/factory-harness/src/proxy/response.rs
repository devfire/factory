use axum::body::{Body, Bytes};
use futures_util::StreamExt as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::pricing::{price_usage_micros, pricing_for};
use super::provider::Provider;
use super::usage::{GrantUsage, InFlightGuard, TokenUsage, add_saturating};

/// Cap on response bytes retained (rolling tail) for usage/cost extraction.
/// Final SSE usage chunks live at the end; streaming is never buffered whole.
const MAX_COST_SCAN_BYTES: usize = 512 * 1024;
/// Cap on one buffered SSE line while parsing usage incrementally: a
/// longer line is dropped (it cannot be a usage event worth pricing).
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;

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
        .map(|value| usage_from_json(&value))
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ResponseUsage {
    pub(crate) tokens: TokenUsage,
    pub(crate) reported_cost_micros: u64,
    pub(crate) has_usage: bool,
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
        // OpenAI Responses API: `response.completed` carries the final
        // `response.usage` (input/output tokens, incl. cached/reasoning).
        .or_else(|| value.get("response").and_then(|r| r.get("usage")))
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
}

impl ResponsePump {
    /// Feeds one upstream chunk through the incremental SSE usage parser:
    /// every complete `data:` line is priced into `accumulated` as it
    /// arrives, so usage survives even if the stream is cut short or the
    /// rolling tail later evicts it.
    fn feed(&mut self, chunk: &[u8]) {
        self.line.extend_from_slice(chunk);
        while let Some(pos) = self.line.iter().position(|b| *b == b'\n') {
            let complete: Vec<u8> = self.line.drain(..=pos).collect();
            self.accumulated.merge(&usage_from_data_line(&complete));
        }
        if self.line.len() > MAX_SSE_LINE_BYTES {
            // One over-long line: drop the buffered prefix; the remainder
            // will not parse as a usage event (see `usage_from_data_line`).
            self.line.clear();
        }
    }

    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        // Incremental usage first, then the tail scan as a fallback for
        // non-streamed JSON bodies (merge is per-field max, so a usage
        // sighting both ways is never double-counted).
        let mut response = self.accumulated;
        response.merge(&extract_response_usage(&self.scan));
        if !response.has_usage {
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
            response.reported_cost_micros,
        );
        // Provider-reported USD wins; otherwise price from the table.
        // Usage that can be priced neither way marks the grant's known
        // cost as partial (non-authoritative) rather than silently zero.
        // A priced model whose usage truncates to 0 micro-USD is still
        // *known* cost (not unknown): only an unpriced-and-unreported
        // response sets `cost_unknown`.
        let pricing = self.model.as_deref().and_then(pricing_for);
        let priced_or_reported = response.reported_cost_micros > 0 || pricing.is_some();
        let known = if response.reported_cost_micros > 0 {
            response.reported_cost_micros
        } else if let Some(pricing) = pricing {
            price_usage_micros(self.provider, pricing, &response.tokens)
        } else {
            0
        };
        if known > 0 {
            add_saturating(&self.usage.known_cost_micros, known);
            for (slot_provider, counter) in Provider::ALL
                .iter()
                .zip(self.usage.known_cost_micros_by_provider.iter())
            {
                if *slot_provider == self.provider {
                    add_saturating(counter, known);
                }
            }
        } else if !priced_or_reported {
            self.usage.cost_unknown.store(true, Ordering::SeqCst);
        }
    }
}

pub(crate) fn pump_body(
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
        line: Vec::new(),
        accumulated: ResponseUsage::default(),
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
                    // Price SSE usage incrementally as chunks arrive, and
                    // retain a rolling tail: usage is reported in final
                    // chunks, however long the stream runs.
                    pump.feed(&chunk);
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
