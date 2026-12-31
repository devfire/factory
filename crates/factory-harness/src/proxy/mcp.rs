//! Host-side MCP reverse proxy: closed method policy, 401 translation,
//! and header hygiene.

mod policy;

pub(super) use policy::jsonrpc_error;
pub use policy::{PolicyAction, evaluate_client_payload};

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use std::sync::Arc;
use tokio::time::Instant;

use super::ProxyState;
use super::grant::{Grant, McpGrantConfig, grant_for};
use super::mcp_relay::{
    RelayContext, admit, build_mcp_response, local_response, refused_local_response,
};
use super::mcp_trace::{McpPendingGuard, McpRequests};
use super::server::error_response;

const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpRoute {
    Server { name: String },
    Messages { name: String, token: String },
}

/// Parse `/mcp/<name>` or `/mcp/<name>/messages/<token>`; rejects encoded,
/// backslash, dot-segment and extra-segment tricks.
#[must_use]
pub fn parse_mcp_route(path: &str) -> Option<McpRoute> {
    if path.contains('%') || path.contains('\\') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').collect();
    let valid_seg = |s: &str| !s.is_empty() && s != "." && s != "..";
    match parts.as_slice() {
        ["", "mcp", name] if valid_seg(name) => Some(McpRoute::Server {
            name: (*name).to_owned(),
        }),
        ["", "mcp", name, "messages", token] if valid_seg(name) && valid_seg(token) => {
            Some(McpRoute::Messages {
                name: (*name).to_owned(),
                token: (*token).to_owned(),
            })
        }
        _ => None,
    }
}

pub(super) fn is_hop(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "content-length"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Build upstream headers: strip credentials/hop-by-hop, identity encoding,
/// forward safe MCP headers, inject the grant bearer token host-side.
#[must_use]
pub fn build_mcp_upstream_headers(headers: &HeaderMap, bearer: Option<&str>) -> HeaderMap {
    let conn: Vec<String> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| {
            v.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let lower = name.as_str();
        if is_hop(lower)
            || conn.iter().any(|c| c == lower)
            || matches!(
                lower,
                "authorization" | "proxy-authorization" | "cookie" | "accept-encoding"
            )
        {
            continue;
        }
        if matches!(
            lower,
            "content-type" | "accept" | "mcp-session-id" | "mcp-protocol-version" | "last-event-id"
        ) {
            out.append(name.clone(), value.clone());
        }
    }
    out.insert(
        axum::http::header::ACCEPT_ENCODING,
        axum::http::HeaderValue::from_static("identity"),
    );
    if let Some(token) = bearer
        && let Ok(v) = axum::http::HeaderValue::from_str(&format!("Bearer {token}"))
    {
        out.insert(axum::http::header::AUTHORIZATION, v);
    }
    out
}

/// Rejects HTTP methods the route does not serve, then picks the upstream URL.
fn resolve_upstream(
    grant: &Grant,
    config: &McpGrantConfig,
    route: &McpRoute,
    method: &Method,
) -> Result<url::Url, Response<Body>> {
    let (allowed, name, token) = match route {
        McpRoute::Server { name } => (
            matches!(*method, Method::GET | Method::POST | Method::DELETE),
            name,
            None,
        ),
        McpRoute::Messages { name, token } => (*method == Method::POST, name, Some(token)),
    };
    if !allowed {
        return Err(error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "unsupported method",
        ));
    }
    let Some(token) = token else {
        return Ok(config.endpoint_url.clone());
    };
    grant
        .sse_endpoints
        .get_for_server(name, token)
        .ok_or_else(|| error_response(StatusCode::NOT_FOUND, "unknown MCP SSE endpoint token"))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_mcp_request(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    req: Request<Body>,
) -> Response<Body> {
    let Some(route) = parse_mcp_route(req.uri().path()) else {
        return error_response(StatusCode::NOT_FOUND, "MCP route not found");
    };
    let grant = match grant_for(&state, &digest) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let (McpRoute::Server { name } | McpRoute::Messages { name, .. }) = &route;
    let name = name.clone();
    // Legacy SSE message posts are answered on a separate stream that
    // outlives this request, so they get no pending guard.
    let is_messages = matches!(route, McpRoute::Messages { .. });
    let Some(config) = grant.mcp_servers.get(&name).cloned() else {
        return error_response(StatusCode::NOT_FOUND, "MCP server not found");
    };
    let upstream_url = match resolve_upstream(&grant, &config, &route, req.method()) {
        Ok(url) => url,
        Err(r) => return r,
    };
    let permit = match admit(&grant) {
        Ok(permit) => permit,
        Err(r) => return r,
    };
    let (parts, body) = req.into_parts();
    let is_post = parts.method == Method::POST;
    let mut forward_body: Option<serde_json::Value> = None;
    let mut local_errors: Vec<serde_json::Value> = Vec::new();
    let mut request_id = serde_json::Value::Null;
    let mut requests = McpRequests::default();
    if is_post {
        let read = tokio::select! {
            () = grant.usage.cancel.cancelled() => return error_response(StatusCode::BAD_GATEWAY, "request cancelled"),
            r = tokio::time::timeout(std::time::Duration::from_secs(30), to_bytes(body, MAX_MCP_BODY_BYTES)) => r,
        };
        let Ok(Ok(bytes)) = read else {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "MCP request body too large");
        };
        if bytes.is_empty() {
            forward_body = None;
        } else {
            // Bounded parse (issue #312): over-budget or malformed
            // bodies are refused before any DOM is materialized.
            let Ok(parsed) = crate::bounded_json::parse_bounded_json(
                &bytes,
                crate::bounded_json::MAX_JSON_NODES,
            ) else {
                return error_response(StatusCode::BAD_REQUEST, "invalid JSON");
            };
            if let Some(id) = parsed.get("id") {
                request_id = id.clone();
            }
            let was_batch = parsed.is_array();
            requests = McpRequests::read(&name, &parsed);
            match evaluate_client_payload(
                parsed,
                config.allowed_tools.as_ref(),
                &grant.task_label,
                &name,
            ) {
                PolicyAction::Local(local) => {
                    grant.usage.mcp_refused(&mut requests, &local);
                    // Issue #518: legacy SSE clients ignore the POST
                    // body and wait on the stream, so answer denials
                    // with a 4xx status they act on immediately.
                    if is_messages && !local.is_empty() {
                        return refused_local_response(local, was_batch);
                    }
                    return local_response(local, was_batch);
                }
                PolicyAction::Forward { items, batch } => {
                    forward_body = Some(if batch {
                        serde_json::Value::Array(items)
                    } else {
                        items.into_iter().next().unwrap_or_default()
                    });
                }
                PolicyAction::Mixed { items, local, .. } => {
                    grant.usage.mcp_refused(&mut requests, &local);
                    local_errors = local;
                    forward_body = Some(serde_json::Value::Array(items));
                }
            }
        }
    }
    let headers = build_mcp_upstream_headers(&parts.headers, config.bearer_value());
    let answer_headers = headers.clone();
    let Ok(method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported method");
    };
    let upstream_url_for_ctx = upstream_url.clone();
    let Ok(rb) = state.mcp_client.request(method, upstream_url) else {
        tracing::warn!(task=%grant.task_label, mcp_server=%name, "MCP upstream refused by egress policy");
        return error_response(StatusCode::BAD_GATEWAY, "MCP upstream request failed");
    };
    let mut rb = rb.headers(headers);
    // Serialize before the upstream wait (issue #312): the parsed DOM
    // is dropped here instead of being held for the whole response.
    let forward_bytes = forward_body.map(|v| serde_json::to_vec(&v).unwrap_or_default());
    if let Some(bytes) = forward_bytes {
        rb = rb.body(bytes);
    } else if !is_post {
        rb = rb.header(axum::http::header::ACCEPT, "text/event-stream");
    }
    let deadline = Instant::now() + grant.limits.mcp.response_timeout;
    let ids = requests.ids();
    grant.usage.mcp_sent(&name, requests);
    let fail = |error: &str| grant.usage.mcp_failed(&name, &ids, error);
    // Dropped before every id is answered, this records the ids still
    // waiting as cancelled instead of leaving them until the step ends.
    let pending = (!is_messages && !ids.is_empty())
        .then(|| McpPendingGuard::new(Arc::clone(&grant.usage), name.clone(), ids.clone()));
    let upstream = tokio::select! {
        () = grant.usage.cancel.cancelled() => return error_response(StatusCode::BAD_GATEWAY, "request cancelled"),
        r = tokio::time::timeout_at(deadline, rb.send()) => match r {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                tracing::warn!(task=%grant.task_label, mcp_server=%name, is_connect=e.is_connect(), "MCP upstream request failed");
                fail("MCP upstream request failed");
                return error_response(StatusCode::BAD_GATEWAY, "MCP upstream request failed");
            }
            Err(_) => {
                fail("MCP upstream timed out");
                return error_response(StatusCode::GATEWAY_TIMEOUT, "MCP upstream timed out");
            }
        },
    };
    let ctx = RelayContext {
        grant: &grant,
        config: &config,
        permit,
        deadline,
        pending,
        client: Arc::clone(&state.mcp_client),
        upstream_url: upstream_url_for_ctx,
        answer_headers,
        is_messages,
    };
    let (response, pending) = build_mcp_response(upstream, ctx, request_id, local_errors).await;
    // A guard still held here settles as an error on an error status and
    // as cancelled on drop; a guard moved into a stream body settles there.
    if !response.status().is_success() && !grant.usage.cancel.is_cancelled() {
        match pending {
            Some(guard) => guard.fail("MCP upstream returned an error"),
            None => fail("MCP upstream returned an error"),
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn allowed() -> HashSet<String> {
        ["read".to_owned()].into_iter().collect()
    }

    #[test]
    fn policy_disallowed_request_notification_and_tools_call() {
        let allowed_tools = allowed();
        let req = serde_json::json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":{}});
        assert_eq!(
            evaluate_client_payload(req, Some(&allowed_tools), "t", "s"),
            PolicyAction::Local(vec![jsonrpc_error(
                &serde_json::json!(7),
                -32601,
                "MCP method not allowed by Factory policy"
            )])
        );
        let notif =
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"});
        assert_eq!(
            evaluate_client_payload(notif, Some(&allowed_tools), "t", "s"),
            PolicyAction::Local(Vec::new())
        );
        let denied = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write"}});
        assert!(
            matches!(evaluate_client_payload(denied, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v[0]["error"]["code"] == -32003)
        );
        let bad = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        assert!(
            matches!(evaluate_client_payload(bad, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v[0]["error"]["code"] == -32602)
        );
        let ok = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}});
        assert!(matches!(
            evaluate_client_payload(ok, Some(&allowed_tools), "t", "s"),
            PolicyAction::Forward { .. }
        ));
        let batch = serde_json::json!([{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":2,"method":"prompts/get"}]);
        assert!(
            matches!(evaluate_client_payload(batch, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v.len() == 1)
        );
    }

    #[test]
    fn initialize_forwards_empty_capabilities_without_roots_sampling_elicitation() {
        let allowed_tools = allowed();
        let init = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"roots":{"listChanged":false},"sampling":{},"elicitation":{},"experimental":{}},"clientInfo":{"name":"omp"}}});
        assert!(
            matches!(evaluate_client_payload(init, Some(&allowed_tools), "t", "s"), PolicyAction::Forward { items, .. } if items.len() == 1 && items[0]["params"]["capabilities"] == serde_json::json!({"experimental":{}})),
            "roots/sampling/elicitation must be stripped (issue #517)"
        );
        // An initialize whose only capability is roots forwards empty
        // capabilities, exactly as issue #517's done-when requires.
        let roots_only = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"roots":{"listChanged":false}}}});
        assert!(
            matches!(evaluate_client_payload(roots_only, Some(&allowed_tools), "t", "s"), PolicyAction::Forward { items, .. } if items[0]["params"]["capabilities"] == serde_json::json!({}))
        );
    }

    #[test]
    fn client_frame_without_method_is_not_forwarded_and_unknown_keys_are_rebuilt() {
        let allowed_tools = allowed();
        let response = serde_json::json!({"jsonrpc":"2.0","id":5,"result":{"ok":true}});
        assert!(
            matches!(evaluate_client_payload(response, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v[0]["error"]["code"] == -32600)
        );
        let sneaky = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{},"extra":"x"},"injected":"y"});
        assert!(matches!(
            evaluate_client_payload(sneaky, Some(&allowed_tools), "t", "s"),
            PolicyAction::Forward { items, .. } if items.len() == 1 && items[0].get("injected").is_none() && items[0]["params"].get("extra").is_none() && items[0]["params"]["name"] == "read"
        ));
    }

    #[test]
    fn route_parser_rejects_tricks() {
        assert!(parse_mcp_route("/mcp/github").is_some());
        assert!(parse_mcp_route("/mcp/github/messages/abc").is_some());
        for bad in ["/mcp/%2e", "/mcp/../x", "/mcp/a/b/c", "/mcp//", "/mcp/a\\b"] {
            assert!(parse_mcp_route(bad).is_none(), "{bad}");
        }
    }
}
