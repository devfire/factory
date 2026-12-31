//! Closed client->server MCP method allowlist and client frame rebuilding.

use std::collections::HashSet;

const MAX_BATCH_ITEMS: usize = 64;
const ALLOWED_METHODS: [&str; 6] = [
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
    "tools/call",
    "notifications/cancelled",
];

pub(in crate::proxy) fn jsonrpc_error(
    id: &serde_json::Value,
    code: i64,
    message: &str,
) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

#[derive(Debug, PartialEq)]
pub enum PolicyAction {
    /// Forward these (re-serialized) items upstream; batch flag preserved.
    Forward {
        items: Vec<serde_json::Value>,
        batch: bool,
    },
    /// Respond locally: JSON-RPC error values (empty = 202 empty body).
    Local(Vec<serde_json::Value>),
    /// Forward `items`, then merge `local` error values into the response.
    Mixed {
        items: Vec<serde_json::Value>,
        batch: bool,
        local: Vec<serde_json::Value>,
    },
}

/// Rebuild an allowed client frame from known fields only, so keys the
/// policy never inspected cannot be reinterpreted by a looser upstream
/// parser. `tools/call` params keep `name`, `arguments` and `_meta`.
fn rebuild_client_frame(
    mut obj: serde_json::Map<String, serde_json::Value>,
    method: &str,
) -> serde_json::Value {
    let mut frame = serde_json::Map::new();
    frame.insert(
        "jsonrpc".to_owned(),
        serde_json::Value::String("2.0".to_owned()),
    );
    if let Some(id) = obj.remove("id") {
        frame.insert("id".to_owned(), id);
    }
    frame.insert(
        "method".to_owned(),
        serde_json::Value::String(method.to_owned()),
    );
    if let Some(params) = obj.remove("params") {
        if method == "initialize" {
            // Issue #517: the proxy drops server->client requests, so
            // the client must not advertise capabilities that elicit
            // them (`roots`, `sampling`, `elicitation`); a server that
            // asks anyway would hang waiting for an answer.
            let mut params = match params {
                serde_json::Value::Object(map) => map,
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_)
                | serde_json::Value::String(_)
                | serde_json::Value::Array(_) => serde_json::Map::new(),
            };
            if let Some(caps) = params
                .get_mut("capabilities")
                .and_then(serde_json::Value::as_object_mut)
            {
                for key in ["roots", "sampling", "elicitation"] {
                    caps.remove(key);
                }
            } else {
                params.insert(
                    "capabilities".to_owned(),
                    serde_json::Value::Object(serde_json::Map::new()),
                );
            }
            frame.insert("params".to_owned(), serde_json::Value::Object(params));
        } else if method == "tools/call" {
            // Move the kept fields out of the parsed params instead of
            // cloning them: the payload is untrusted sandbox input and
            // the borrow-based version cloned the tree twice (issue #312).
            let kept = match params {
                serde_json::Value::Object(mut params) => {
                    let mut kept = serde_json::Map::new();
                    for key in ["name", "arguments", "_meta"] {
                        if let Some(value) = params.remove(key) {
                            kept.insert(key.to_owned(), value);
                        }
                    }
                    kept
                }
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_)
                | serde_json::Value::String(_)
                | serde_json::Value::Array(_) => serde_json::Map::new(),
            };
            frame.insert("params".to_owned(), serde_json::Value::Object(kept));
        } else {
            frame.insert("params".to_owned(), params);
        }
    } else if method == "initialize" {
        frame.insert("params".to_owned(), serde_json::json!({"capabilities":{}}));
    }
    serde_json::Value::Object(frame)
}

/// Closed client->server method allowlist (B4). Pure and unit-tested.
#[must_use]
#[allow(clippy::too_many_lines)]
/// Takes the parsed payload by value (issue #312): the items are moved
/// into the rebuilt frames instead of being cloned into a second copy
/// of the whole tree before policy evaluation.
pub fn evaluate_client_payload(
    value: serde_json::Value,
    allowed_tools: Option<&HashSet<String>>,
    task: &str,
    server: &str,
) -> PolicyAction {
    let (items, batch) = match value {
        serde_json::Value::Array(items) => (items, true),
        other @ (serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Object(_)) => (vec![other], false),
    };
    if items.len() > MAX_BATCH_ITEMS {
        return PolicyAction::Local(vec![jsonrpc_error(
            &serde_json::Value::Null,
            -32600,
            "MCP batch too large",
        )]);
    }
    let mut forward = Vec::new();
    let mut local = Vec::new();
    for item in items {
        let serde_json::Value::Object(obj) = item else {
            local.push(jsonrpc_error(
                &serde_json::Value::Null,
                -32600,
                "invalid MCP request",
            ));
            continue;
        };
        let id = obj.get("id").cloned();
        let has_id = id.as_ref().is_some_and(|i| !i.is_null());
        // Owned, so the frame below can move `obj` out (issue #312).
        let method = obj
            .get("method")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let Some(method) = method else {
            // Fail closed: a client frame without a method is not a request
            // or notification this proxy may forward. Content a looser
            // upstream parser could reinterpret (e.g. result/error frames)
            // must never pass through unchecked.
            if has_id {
                local.push(jsonrpc_error(
                    &id.unwrap_or_default(),
                    -32600,
                    "invalid MCP request",
                ));
            }
            continue;
        };
        if !ALLOWED_METHODS.contains(&method.as_str()) {
            if has_id {
                local.push(jsonrpc_error(
                    &id.unwrap_or_default(),
                    -32601,
                    "MCP method not allowed by Factory policy",
                ));
            }
            continue; // notifications: silently swallowed (202 upstream of handler)
        }
        if method == "tools/call" {
            let name = obj
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(serde_json::Value::as_str);
            match name {
                Some(n) if !n.is_empty() => {
                    let allowed = allowed_tools.is_none_or(|s| s.contains(n));
                    tracing::info!(
                        task,
                        mcp_server = server,
                        tool_name = n,
                        decision = if allowed { "allow" } else { "deny" },
                        "MCP tools/call policy"
                    );
                    if !allowed {
                        if has_id {
                            local.push(jsonrpc_error(
                                &id.unwrap_or_default(),
                                -32003,
                                "tool not allowed for this MCP server",
                            ));
                        }
                        continue;
                    }
                }
                _ => {
                    if has_id {
                        local.push(jsonrpc_error(
                            &id.unwrap_or_default(),
                            -32602,
                            "tools/call requires params.name",
                        ));
                    }
                    continue;
                }
            }
        }
        forward.push(rebuild_client_frame(obj, &method));
    }
    match (forward.is_empty(), local.is_empty()) {
        (true, true) => PolicyAction::Local(Vec::new()),
        (true, false) => PolicyAction::Local(local),
        (false, true) => PolicyAction::Forward {
            items: forward,
            batch,
        },
        (false, false) => PolicyAction::Mixed {
            items: forward,
            batch: true,
            local,
        },
    }
}
