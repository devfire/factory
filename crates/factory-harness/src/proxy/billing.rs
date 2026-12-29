//! Conservative billing for responses that do not report their usage.

use axum::http::Method;
use serde_json::Value;

use super::provider::Provider;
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
            max_output_tokens: (!embedding).then(|| requested_output_tokens(body_json)),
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
}

/// Largest output limit named by any provider dialect. A dialect's unused
/// spellings can only raise the estimate, never lower it.
fn requested_output_tokens(body_json: Option<&Value>) -> u64 {
    let Some(body) = body_json else {
        return MAX_OUTPUT_TOKENS;
    };
    [
        "/max_tokens",
        "/max_completion_tokens",
        "/max_output_tokens",
        "/generationConfig/maxOutputTokens",
    ]
    .into_iter()
    .filter_map(|pointer| body.pointer(pointer).and_then(Value::as_u64))
    .max()
    .unwrap_or(MAX_OUTPUT_TOKENS)
    .min(MAX_OUTPUT_TOKENS)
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
