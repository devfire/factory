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
            let est = RequestEstimate::for_request(
                provider,
                &Method::POST,
                rest,
                b"{}",
                Some(&body),
            )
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
}
