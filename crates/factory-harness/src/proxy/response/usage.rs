//! Provider-dialect response usage extraction (JSON bodies, SSE `data:`
//! lines, and bounded fragment salvage for over-long lines).

use super::super::pricing::usd_f64_to_micros;
use super::super::usage::TokenUsage;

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
pub(super) fn usage_from_fragment(fragment: &[u8]) -> ResponseUsage {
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
pub(super) fn usage_from_data_line(line: &[u8]) -> ResponseUsage {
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
    pub(super) is_final: bool,
}

impl ResponseUsage {
    /// Merges a later sighting: SSE usage reports are cumulative/final, so
    /// per-field max (not sum) avoids double-counting streamed chunks.
    pub(super) fn merge(&mut self, other: &Self) {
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
