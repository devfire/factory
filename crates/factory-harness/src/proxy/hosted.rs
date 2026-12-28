//! Deny-by-default policy for provider-side tools and connectors.
//!
//! Anything the provider executes or fetches on the sandbox's behalf (hosted
//! search/fetch/code tools, remote MCP connectors, routing plugins, remote
//! content URLs) bypasses the egress allowlist and Factory's MCP tool policy,
//! and may be billed outside token pricing. Only client-executed tools and
//! inline content pass, unless the operator opts the provider out.
//!
//! Models that search on their own (e.g. search-tuned or research models)
//! cannot be recognized from the request and are not covered.

use axum::body::Body;
use axum::http::{Response, StatusCode};
use serde_json::{Map, Value};

use super::grant::Grant;
use super::provider::Provider;
use super::server::error_response;

/// Top-level request fields that attach server-side capabilities.
const CONNECTOR_FIELDS: [&str; 6] = [
    "mcp_servers",
    "container",
    "plugins",
    "web_search_options",
    "prompt",
    "preset",
];

/// Request fields holding conversation content (which may reference URLs).
const CONTENT_FIELDS: [&str; 6] = [
    "messages",
    "input",
    "system",
    "content",
    "contents",
    "systemInstruction",
];

/// Refuses bodies that would have the provider run tools or fetch URLs.
/// Fail closed: a body that cannot be inspected is not forwarded.
pub(super) fn enforce(
    provider: Provider,
    body_json: Option<&serde_json::Value>,
    grant: &Grant,
) -> Result<(), Response<Body>> {
    let Some(object) = body_json.and_then(serde_json::Value::as_object) else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object",
        ));
    };
    let Some(reason) = violation(provider, object) else {
        return Ok(());
    };
    Err(reject(provider, grant, reason))
}

/// Limits generation features that the grant cannot track or price. This
/// policy also applies when the operator has enabled hosted tools.
pub(super) fn enforce_generation_limits(
    provider: Provider,
    body_json: Option<&Value>,
    grant: &Grant,
) -> Result<(), Response<Body>> {
    if let Some(reason) = body_json
        .and_then(Value::as_object)
        .and_then(|body| generation_limit_violation(provider, body))
    {
        return Err(reject(provider, grant, reason));
    }
    Ok(())
}

fn reject(provider: Provider, grant: &Grant, reason: &'static str) -> Response<Body> {
    tracing::warn!(
        provider = provider.segment(),
        task = %grant.task_label,
        reason,
        "credential proxy rejected request"
    );
    error_response(
        StatusCode::FORBIDDEN,
        &format!("{reason} not allowed for this task"),
    )
}

fn generation_limit_violation(
    provider: Provider,
    body: &Map<String, Value>,
) -> Option<&'static str> {
    if provider == Provider::OpenAi {
        if body.get("background").and_then(Value::as_bool) == Some(true) {
            return Some("background response");
        }
        if body.get("store").and_then(Value::as_bool) == Some(true) {
            return Some("stored response");
        }
    }
    let tier = body.get("service_tier").filter(|tier| !tier.is_null());
    let allowed = match (provider, tier) {
        (_, None) | (Provider::Google, _) => true,
        (Provider::Anthropic, Some(tier)) => {
            matches!(tier.as_str(), Some("auto" | "standard_only"))
        }
        (Provider::OpenAi | Provider::OpenRouter | Provider::Bedrock, Some(tier)) => {
            matches!(tier.as_str(), Some("auto" | "default"))
        }
    };
    (!allowed).then_some("premium service tier")
}

/// Why a generation request body is refused, or `None` when it only uses
/// client-executed tools and inline content.
fn violation(provider: Provider, body: &Map<String, Value>) -> Option<&'static str> {
    if CONNECTOR_FIELDS
        .iter()
        .any(|field| body.get(*field).is_some_and(|v| !is_blank(v)))
    {
        return Some("provider connector or plugin field");
    }
    let routed = body
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(body.get("model"))
        .filter_map(Value::as_str);
    for model in routed {
        if model.contains("@preset") || model.split(':').any(|part| part == "online") {
            return Some("provider-side model routing suffix or preset");
        }
    }
    if !tools_allowed(provider, body.get("tools")) {
        return Some("provider-hosted tool");
    }
    // Responses API input items can introduce further tools mid-conversation.
    let mut items = body
        .get("input")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    if items.any(|item| !tools_allowed(provider, item.get("tools"))) {
        return Some("provider-hosted tool");
    }
    let remote = CONTENT_FIELDS
        .iter()
        .chain(&["system_instruction"])
        .any(|field| body.get(*field).is_some_and(has_remote_reference));
    if remote {
        return Some("remote content URL");
    }
    // Google `countTokens` nests a whole generation request.
    ["generateContentRequest", "generate_content_request"]
        .iter()
        .filter_map(|field| body.get(*field).and_then(Value::as_object))
        .find_map(|nested| violation(provider, nested))
}

fn is_blank(value: &Value) -> bool {
    value.is_null()
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(Map::is_empty)
}

fn tools_allowed(provider: Provider, tools: Option<&Value>) -> bool {
    match tools {
        None | Some(Value::Null) => true,
        Some(Value::Array(tools)) => tools.iter().all(|tool| client_tool(provider, tool)),
        Some(Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Object(_)) => false,
    }
}

/// Allowlist of tool shapes that the client (not the provider) executes.
fn client_tool(provider: Provider, tool: &Value) -> bool {
    let Some(tool) = tool.as_object() else {
        return false;
    };
    let kind = tool.get("type").map(Value::as_str);
    match provider {
        Provider::Google => tool.keys().all(|key| {
            matches!(
                key.as_str(),
                "functionDeclarations" | "function_declarations" | "computerUse" | "computer_use"
            )
        }),
        Provider::Anthropic => match kind {
            None => true,
            Some(kind) => kind.is_some_and(|kind| {
                kind == "custom"
                    || ["bash_", "text_editor_", "computer_", "memory_"]
                        .iter()
                        .any(|prefix| kind.starts_with(prefix))
            }),
        },
        Provider::OpenAi | Provider::OpenRouter | Provider::Bedrock => match kind.flatten() {
            Some(
                "function"
                | "custom"
                | "local_shell"
                | "apply_patch"
                | "computer"
                | "computer_use_preview",
            ) => true,
            Some("namespace") => tools_allowed(provider, tool.get("tools")),
            // `shell` also has provider-hosted container environments.
            Some("shell") => {
                tool.get("environment")
                    .and_then(|env| env.get("type"))
                    .and_then(Value::as_str)
                    == Some("local")
            }
            Some(_) | None => false,
        },
    }
}

/// Whether content asks the provider to fetch something by URL. Model-written
/// tool arguments and tool results replayed in history are free-form and are
/// not inspected.
fn has_remote_reference(value: &Value) -> bool {
    if let Some(items) = value.as_array() {
        return items.iter().any(has_remote_reference);
    }
    let Some(object) = value.as_object() else {
        return false;
    };
    let is_tool_use = object.get("type").and_then(Value::as_str) == Some("tool_use");
    object.iter().any(|(key, child)| match key.as_str() {
        "image_url" | "video_url" | "audio_url" | "file_url" => {
            let url = child.get("url").unwrap_or(child);
            !child.is_null() && !url.as_str().is_some_and(is_data_url)
        }
        // OpenAI-style `file_data` is base64 (no `://`); `OpenRouter` also
        // accepts a URL there, and Google's object form is always a URI.
        "file_data" | "fileData" => {
            !child.is_null()
                && !child
                    .as_str()
                    .is_some_and(|data| is_data_url(data) || !data.contains("://"))
        }
        "source" => child.get("type").and_then(Value::as_str) == Some("url"),
        "input" if is_tool_use => false,
        "functionCall" | "function_call" => false,
        "functionResponse" | "function_response" => {
            child.get("parts").is_some_and(has_remote_reference)
        }
        _ => has_remote_reference(child),
    })
}

fn is_data_url(url: &str) -> bool {
    url.get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("data:"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn denies_hosted_features_and_passes_client_tools_per_provider() {
        use Provider::{Anthropic, Bedrock, Google, OpenAi, OpenRouter};
        let allowed = [
            (
                Anthropic,
                json!({"tools": [{"name": "f"}, {"type": "bash_20250124"}],
                "messages": [{"content": [{"type": "tool_use",
                    "input": {"source": {"type": "url"}}}]}]}),
            ),
            (
                OpenAi,
                json!({"tools": [{"type": "function"}], "input": [{"content":
                [{"type": "input_image", "image_url": "data:image/png;base64,AA"}]}]}),
            ),
            (
                OpenRouter,
                json!({"tools": [{"type": "function"}], "plugins": []}),
            ),
            (Google, json!({"tools": [{"functionDeclarations": []}]})),
            (Bedrock, json!({"tools": [{"type": "function"}]})),
        ];
        for (provider, body) in allowed {
            assert_eq!(
                violation(provider, body.as_object().unwrap()),
                None,
                "{body}"
            );
        }
        let denied = [
            (
                Anthropic,
                json!({"tools": [{"type": "web_fetch_20250910"}]}),
            ),
            (
                Anthropic,
                json!({"mcp_servers": [{"url": "https://x.test"}]}),
            ),
            (
                Anthropic,
                json!({"messages": [{"content": [{"type": "image",
                "source": {"type": "url", "url": "https://x.test"}}]}]}),
            ),
            (OpenAi, json!({"tools": [{"type": "mcp"}]})),
            (
                OpenAi,
                json!({"input": [{"type": "additional_tools",
                "tools": [{"type": "web_search"}]}]}),
            ),
            (OpenRouter, json!({"plugins": [{"id": "web"}]})),
            (OpenRouter, json!({"model": "vendor/model:online"})),
            (Google, json!({"tools": [{"googleSearch": {}}]})),
            (
                Google,
                json!({"generateContentRequest": {"tools": [{"urlContext": {}}]}}),
            ),
            (
                Bedrock,
                json!({"messages": [{"content": [{"type": "image_url",
                "image_url": {"url": "https://x.test"}}]}]}),
            ),
        ];
        for (provider, body) in denied {
            assert!(
                violation(provider, body.as_object().unwrap()).is_some(),
                "{body}"
            );
        }
    }
}
