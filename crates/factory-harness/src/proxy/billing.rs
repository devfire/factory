//! Conservative billing for responses that do not report their usage.

use axum::body::Body;
use axum::http::{Method, Response, StatusCode};
use serde_json::Value;

use super::grant::Grant;
use super::provider::Provider;
use super::server::error_response;
use super::usage::TokenUsage;

/// Prose and code run at 3 to 4 bytes per token; the low end overestimates.
const BYTES_PER_TOKEN: u64 = 3;
/// Ceiling on a requested output limit, and the output assumed for a
/// generation request that sets no limit of its own: reasoning models can
/// produce far more than a chat default, so a low guess under-bills spend
/// that the provider may still charge once the response is cut off.
/// The sandbox picks that number, so an absurd one must not drain the
/// tenant connection's spend ledger.
const MAX_OUTPUT_TOKENS: u64 = 128_000;

/// Upper estimate of the tokens encoded in `bytes`.
pub(crate) fn estimate_tokens(bytes: u64) -> u64 {
    bytes.div_ceil(BYTES_PER_TOKEN)
}

/// What a billable request may cost, for when its response does not say.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestEstimate {
    input_tokens: u64,
    /// `None` for embedding routes, which bill no output.
    max_output_tokens: Option<u64>,
}

impl RequestEstimate {
    /// Returns `None` for routes that are not billed (discovery, token counts).
    pub(crate) fn for_request(
        provider: Provider,
        method: &Method,
        rest: &str,
        body: &[u8],
        body_json: Option<&Value>,
    ) -> Option<Self> {
        if !provider.expects_usage(method, rest) {
            return None;
        }
        let embedding = rest.ends_with("/embeddings") || rest.ends_with(":embedContent");
        Some(Self {
            input_tokens: estimate_tokens(u64::try_from(body.len()).unwrap_or(u64::MAX)),
            max_output_tokens: (!embedding)
                .then(|| requested_output_tokens(provider, rest, body_json)),
        })
    }

    /// Token usage to bill after `relayed_bytes` of response reached the
    /// sandbox without any usage report.
    pub(crate) fn unreported_usage(self, relayed_bytes: u64) -> TokenUsage {
        TokenUsage {
            input_tokens: self.input_tokens,
            output_tokens: self
                .max_output_tokens
                .map_or(0, |max| max.max(estimate_tokens(relayed_bytes))),
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
        }
    }

    /// Token usage to bill when a 2xx response completed with an explicit
    /// provider error payload and no content or usage: at most the input
    /// estimate (no output tokens).
    pub(crate) fn input_only_usage(self) -> TokenUsage {
        TokenUsage {
            input_tokens: self.input_tokens,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
        }
    }
}

/// Whether `value` is a non-empty content field (array, non-empty string, or
/// non-empty object) that disqualifies a payload from being error-only.
fn is_non_empty_content(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// Whether a single JSON payload represents an explicit provider error with
/// no generated content (e.g. Anthropic `{"type":"error","error":{...}}`,
/// OpenAI/OpenRouter/Google `{"error":{...}}`).
fn is_error_payload(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    let has_content = [
        "choices",
        "candidates",
        "content",
        "output",
        "output_text",
        "delta",
    ]
    .into_iter()
    .any(|key| obj.get(key).is_some_and(is_non_empty_content));
    if has_content {
        return false;
    }
    let is_error_type = obj.get("type").and_then(Value::as_str) == Some("error");
    let has_error_field = obj.get("error").is_some_and(|err| match err {
        Value::Object(map) => !map.is_empty(),
        Value::String(s) => !s.is_empty(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => false,
    });
    is_error_type || has_error_field
}

fn is_keep_alive_event(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|obj| obj.get("type").and_then(Value::as_str) == Some("ping"))
}

/// Whether a completed 2xx response body consists solely of an explicit
/// provider error payload (non-streaming JSON or SSE) with no generated
/// content. Fails closed: any unrecognized or non-error data frame returns
/// `false`.
pub(crate) fn is_error_only_body(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return is_error_payload(&value);
    }
    let mut saw_error = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with(':')
            || line.starts_with("event:")
            || line.starts_with("id:")
            || line.starts_with("retry:")
        {
            continue;
        }
        let Some(data) = line.strip_prefix("data:") else {
            return false;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            return false;
        };
        if is_keep_alive_event(&value) {
            continue;
        }
        if is_error_payload(&value) {
            saw_error = true;
        } else {
            return false;
        }
    }
    saw_error
}

/// Output-limit and choice-count JSON pointers defined by `(provider, rest)`.
/// Reading only the route's own fields ensures an unused dialect spelling
/// cannot replace the default `MAX_OUTPUT_TOKENS`.
fn route_output_fields(
    provider: Provider,
    rest: &str,
) -> (&'static [&'static str], Option<&'static str>) {
    match provider {
        Provider::Anthropic => (&["/max_tokens"], None),
        Provider::OpenAi | Provider::OpenRouter => {
            if rest.ends_with("/responses") {
                (&["/max_output_tokens"], None)
            } else {
                (&["/max_tokens", "/max_completion_tokens"], Some("/n"))
            }
        }
        Provider::Google => (
            &["/generationConfig/maxOutputTokens"],
            Some("/generationConfig/candidateCount"),
        ),
        Provider::Bedrock => (&["/max_tokens", "/max_completion_tokens"], Some("/n")),
    }
}

/// Output token limit named by the route's own fields, multiplied by the
/// requested number of choices (`n` / `candidateCount`) and capped at
/// [`MAX_OUTPUT_TOKENS`].
fn requested_output_tokens(provider: Provider, rest: &str, body_json: Option<&Value>) -> u64 {
    let Some(body) = body_json else {
        return MAX_OUTPUT_TOKENS;
    };
    let (limit_fields, choice_field) = route_output_fields(provider, rest);
    let per_choice = limit_fields
        .iter()
        .filter_map(|pointer| body.pointer(pointer).and_then(Value::as_u64))
        .max()
        .unwrap_or(MAX_OUTPUT_TOKENS)
        .min(MAX_OUTPUT_TOKENS);
    let choices = choice_field
        .and_then(|pointer| body.pointer(pointer).and_then(Value::as_u64))
        .map_or(1, |n| n.max(1));
    per_choice.saturating_mul(choices).min(MAX_OUTPUT_TOKENS)
}

/// Enforces billing-critical request parameters regardless of whether
/// hosted tools are enabled for the provider:
/// - Rejects premium or unrecognized `service_tier` values (e.g. `"priority"`,
///   `"scale"`) that bill above standard list prices.
/// - Rejects Anthropic `"speed"` modes other than `"standard"` (e.g. `"fast"`).
/// - Rejects `"background": true` (finishes asynchronously out of proxy view).
pub(crate) fn enforce_billing_policy(
    provider: Provider,
    body_json: Option<&Value>,
    grant: &Grant,
) -> Result<(), Response<Body>> {
    let Some(object) = body_json.and_then(Value::as_object) else {
        return Ok(());
    };
    if let Some(tier) = object.get("service_tier")
        && !tier.is_null()
    {
        let Some(tier_str) = tier.as_str() else {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "service_tier must be a string",
            ));
        };
        if !matches!(tier_str, "auto" | "default" | "standard_only" | "flex") {
            tracing::warn!(
                provider = provider.segment(),
                task = %grant.task_label,
                service_tier = tier_str,
                "credential proxy rejected unsupported service_tier"
            );
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "unsupported service_tier not allowed for this task",
            ));
        }
    }
    if provider == Provider::Anthropic
        && let Some(speed) = object.get("speed")
        && !speed.is_null()
    {
        let Some(speed_str) = speed.as_str() else {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "speed must be a string",
            ));
        };
        if speed_str != "standard" {
            tracing::warn!(
                provider = provider.segment(),
                task = %grant.task_label,
                speed = speed_str,
                "credential proxy rejected unsupported Anthropic speed tier"
            );
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "unsupported speed tier not allowed for this task",
            ));
        }
    }
    if object.get("background") == Some(&Value::Bool(true)) {
        tracing::warn!(
            provider = provider.segment(),
            task = %grant.task_label,
            "credential proxy rejected background generation"
        );
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "background generation not allowed for this task",
        ));
    }
    Ok(())
}

/// Makes a chat-completions stream end with a usage chunk. That chunk is
/// opt-in, so the sandbox could otherwise stream without reporting spend.
pub(crate) fn request_stream_usage(rest: &str, body: &mut Value) {
    if !rest.ends_with("v1/chat/completions") {
        return;
    }
    let Some(request) = body
        .as_object_mut()
        .filter(|request| request.get("stream") == Some(&Value::Bool(true)))
    else {
        return;
    };
    let options = request.entry("stream_options").or_insert(Value::Null);
    if let Some(options) = options.as_object_mut() {
        options.insert("include_usage".to_owned(), Value::Bool(true));
    } else {
        *options = serde_json::json!({ "include_usage": true });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chat_route_ignores_unused_max_output_tokens_field() {
        let body = json!({ "model": "gpt-5.2", "max_output_tokens": 1 });
        for (provider, rest) in [
            (Provider::OpenRouter, "api/v1/chat/completions"),
            (Provider::OpenAi, "v1/chat/completions"),
            (Provider::Bedrock, "openai/v1/chat/completions"),
        ] {
            let est =
                RequestEstimate::for_request(provider, &Method::POST, rest, b"{}", Some(&body))
                    .expect("billable chat route");
            assert_eq!(
                est.unreported_usage(0).output_tokens,
                MAX_OUTPUT_TOKENS,
                "{provider:?} {rest}"
            );
        }
    }

    #[test]
    fn route_output_tokens_only_reads_route_fields_and_multiplies_choices() {
        // Responses route reads max_output_tokens, ignores max_tokens.
        let responses_wrong = json!({ "max_tokens": 1 });
        assert_eq!(
            requested_output_tokens(Provider::OpenAi, "v1/responses", Some(&responses_wrong)),
            MAX_OUTPUT_TOKENS
        );
        let responses_right = json!({ "max_output_tokens": 500 });
        assert_eq!(
            requested_output_tokens(
                Provider::OpenRouter,
                "api/v1/responses",
                Some(&responses_right)
            ),
            500
        );

        // Anthropic messages reads max_tokens, ignores max_output_tokens.
        let anthropic_wrong = json!({ "max_output_tokens": 1 });
        assert_eq!(
            requested_output_tokens(Provider::Anthropic, "v1/messages", Some(&anthropic_wrong)),
            MAX_OUTPUT_TOKENS
        );
        let anthropic_right = json!({ "max_tokens": 750 });
        assert_eq!(
            requested_output_tokens(Provider::Anthropic, "v1/messages", Some(&anthropic_right)),
            750
        );

        // Chat completions multiplies by `n` (clamped to >= 1 and <= MAX_OUTPUT_TOKENS).
        let chat_multi = json!({ "max_tokens": 500, "n": 4 });
        assert_eq!(
            requested_output_tokens(Provider::OpenAi, "v1/chat/completions", Some(&chat_multi)),
            2_000
        );
        let chat_zero_n = json!({ "max_completion_tokens": 500, "n": 0 });
        assert_eq!(
            requested_output_tokens(Provider::OpenAi, "v1/chat/completions", Some(&chat_zero_n)),
            500
        );
        let chat_huge_n = json!({ "max_tokens": 50_000, "n": 10 });
        assert_eq!(
            requested_output_tokens(Provider::OpenAi, "v1/chat/completions", Some(&chat_huge_n)),
            MAX_OUTPUT_TOKENS
        );

        // Google reads generationConfig.maxOutputTokens * candidateCount, ignores max_tokens.
        let google_wrong = json!({ "max_tokens": 1 });
        assert_eq!(
            requested_output_tokens(
                Provider::Google,
                "v1beta/models/gemini-2.5-flash:generateContent",
                Some(&google_wrong)
            ),
            MAX_OUTPUT_TOKENS
        );
        let google_multi = json!({
            "generationConfig": { "maxOutputTokens": 400, "candidateCount": 3 }
        });
        assert_eq!(
            requested_output_tokens(
                Provider::Google,
                "v1beta/models/gemini-2.5-flash:streamGenerateContent",
                Some(&google_multi)
            ),
            1_200
        );
    }

    #[test]
    fn error_only_body_matches_provider_errors_and_rejects_content() {
        assert!(is_error_only_body(
            br#"data: {"error":{"message":"overloaded"}}

data: [DONE]
"#
        ));
        assert!(is_error_only_body(
            b": OPENROUTER PROCESSING\n\ndata: {\"error\":{\"code\":503,\"message\":\"overloaded\"}}\n\n"
        ));
        assert!(is_error_only_body(
            b"event: ping\ndata: {\"type\":\"ping\"}\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n"
        ));
        assert!(is_error_only_body(
            br#"{"error":{"message":"overloaded","type":"server_error"}}"#
        ));

        // Must fail closed when content appeared before the error, when there is
        // no error payload, or when error is null.
        assert!(!is_error_only_body(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"error\":{\"message\":\"overloaded\"}}\n\n"
        ));
        assert!(!is_error_only_body(b"data: [DONE]\n\n"));
        assert!(!is_error_only_body(br#"{"error":null,"choices":[]}"#));
        assert!(!is_error_only_body(b""));
    }
}
