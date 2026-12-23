//! Host-side MCP reverse proxy: closed method policy, 401 translation,
//! header hygiene, and pre-flight readiness probe.
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use factory_core::mcp::McpTransport;
use futures_util::StreamExt as _;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::ProxyState;
use super::grant::{Grant, McpGrantConfig, grant_for};
use super::mcp_sse::{SseFrameTransformer, SseTransformConfig, transform_jsonrpc_value};
use super::server::error_response;

const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_BATCH_ITEMS: usize = 64;
const ALLOWED_METHODS: [&str; 6] = [
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
    "tools/call",
    "notifications/cancelled",
];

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

fn jsonrpc_error(id: &serde_json::Value, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

#[derive(Debug, PartialEq)]
pub enum PolicyAction {
    /// Forward these (re-serialized) items upstream; batch flag preserved.
    Forward { items: Vec<serde_json::Value>, batch: bool },
    /// Respond locally: JSON-RPC error values (empty = 202 empty body).
    Local(Vec<serde_json::Value>),
    /// Forward `items`, then merge `local` error values into the response.
    Mixed {
        items: Vec<serde_json::Value>,
        batch: bool,
        local: Vec<serde_json::Value>,
    },
}

/// Closed client->server method allowlist (B4). Pure and unit-tested.
#[must_use]
pub fn evaluate_client_payload(
    value: &serde_json::Value,
    allowed_tools: Option<&HashSet<String>>,
    task: &str,
    server: &str,
) -> PolicyAction {
    let (items, batch) = match value {
        serde_json::Value::Array(items) => (items.clone(), true),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) | serde_json::Value::String(_) | serde_json::Value::Object(_) => (vec![value.clone()], false),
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
    for item in &items {
        let Some(obj) = item.as_object() else {
            local.push(jsonrpc_error(&serde_json::Value::Null, -32600, "invalid MCP request"));
            continue;
        };
        let id = obj.get("id").cloned();
        let has_id = id.as_ref().is_some_and(|i| !i.is_null());
        let method = obj.get("method").and_then(serde_json::Value::as_str);
        let Some(method) = method else {
            // A response or malformed frame from the client: pass through
            // only if it carries no method (JSON-RPC response to upstream).
            if obj.contains_key("result") || obj.contains_key("error") {
                forward.push(item.clone());
            } else if has_id {
                local.push(jsonrpc_error(&id.unwrap_or_default(), -32600, "invalid MCP request"));
            }
            continue;
        };
        if !ALLOWED_METHODS.contains(&method) {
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
                    tracing::info!(task, mcp_server = server, tool_name = n, decision = if allowed { "allow" } else { "deny" }, "MCP tools/call policy");
                    if !allowed {
                        if has_id {
                            local.push(jsonrpc_error(&id.unwrap_or_default(), -32003, "tool not allowed for this MCP server"));
                        }
                        continue;
                    }
                }
                _ => {
                    if has_id {
                        local.push(jsonrpc_error(&id.unwrap_or_default(), -32602, "tools/call requires params.name"));
                    }
                    continue;
                }
            }
        }
        forward.push(item.clone());
    }
    match (forward.is_empty(), local.is_empty()) {
        (true, true) => PolicyAction::Local(Vec::new()),
        (true, false) => PolicyAction::Local(local),
        (false, true) => PolicyAction::Forward { items: forward, batch },
        (false, false) => PolicyAction::Mixed { items: forward, batch: true, local },
    }
}

fn is_hop(name: &str) -> bool {
    matches!(name, "host" | "content-length" | "connection" | "keep-alive" | "proxy-connection" | "te" | "trailer" | "trailers" | "transfer-encoding" | "upgrade")
}

/// Build upstream headers: strip credentials/hop-by-hop, identity encoding,
/// forward safe MCP headers, inject the grant bearer token host-side.
#[must_use]
pub fn build_mcp_upstream_headers(headers: &HeaderMap, bearer: Option<&str>) -> HeaderMap {
    let conn: Vec<String> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .collect();
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let lower = name.as_str();
        if is_hop(lower)
            || conn.iter().any(|c| c == lower)
            || matches!(lower, "authorization" | "proxy-authorization" | "cookie" | "accept-encoding")
        {
            continue;
        }
        if matches!(lower, "content-type" | "accept" | "mcp-session-id" | "mcp-protocol-version" | "last-event-id") {
            out.append(name.clone(), value.clone());
        }
    }
    out.insert(axum::http::header::ACCEPT_ENCODING, axum::http::HeaderValue::from_static("identity"));
    if let Some(token) = bearer
        && let Ok(v) = axum::http::HeaderValue::from_str(&format!("Bearer {token}"))
    {
        out.insert(axum::http::header::AUTHORIZATION, v);
    }
    out
}

fn local_response(local: Vec<serde_json::Value>, batch: bool) -> Response<Body> {
    if local.is_empty() {
        return Response::builder().status(StatusCode::ACCEPTED).body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let body = if batch || local.len() > 1 {
        serde_json::Value::Array(local).to_string()
    } else {
        local.into_iter().next().map_or_else(String::new, |v| v.to_string())
    };
    Response::builder().status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body)).unwrap_or_else(|_| Response::new(Body::empty()))
}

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
    let (name, token) = match &route {
        McpRoute::Server { name } => (name.clone(), None),
        McpRoute::Messages { name, token } => (name.clone(), Some(token.clone())),
    };
    let Some(config) = grant.mcp_servers.get(&name).cloned() else {
        return error_response(StatusCode::NOT_FOUND, "MCP server not found");
    };
    let upstream_url = if let Some(tok) = &token {
        let map = grant.sse_endpoints.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match map.get(tok) {
            Some(u) => u.clone(),
            None => return error_response(StatusCode::NOT_FOUND, "unknown MCP SSE endpoint token"),
        }
    } else {
        config.endpoint_url.clone()
    };
    grant.usage.mcp_requests.fetch_add(1, Ordering::SeqCst);
    let (parts, body) = req.into_parts();
    let is_post = parts.method == Method::POST;
    let mut forward_body: Option<serde_json::Value> = None;
    let mut local_errors: Vec<serde_json::Value> = Vec::new();
    let mut request_id = serde_json::Value::Null;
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
            let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                return error_response(StatusCode::BAD_REQUEST, "invalid JSON");
            };
            if let Some(id) = parsed.get("id") {
                request_id = id.clone();
            }
            match evaluate_client_payload(&parsed, config.allowed_tools.as_ref(), &grant.task_label, &name) {
                PolicyAction::Local(local) => {
                    let batch = parsed.is_array();
                    return local_response(local, batch);
                }
                PolicyAction::Forward { items, batch } => {
                    forward_body = Some(if batch { serde_json::Value::Array(items) } else { items.into_iter().next().unwrap_or_default() });
                }
                PolicyAction::Mixed { items, local, .. } => {
                    local_errors = local;
                    forward_body = Some(serde_json::Value::Array(items));
                }
            }
        }
    }
    let headers = build_mcp_upstream_headers(&parts.headers, config.bearer_value());
    let Ok(method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported method");
    };
    let mut rb = state.mcp_client.request(method, upstream_url).headers(headers);
    if let Some(v) = &forward_body {
        rb = rb.body(serde_json::to_vec(v).unwrap_or_default());
    } else if !is_post {
        rb = rb.header(axum::http::header::ACCEPT, "text/event-stream");
    }
    let upstream = tokio::select! {
        () = grant.usage.cancel.cancelled() => return error_response(StatusCode::BAD_GATEWAY, "request cancelled"),
        r = rb.send() => match r { Ok(r) => r, Err(e) => {
            tracing::warn!(task=%grant.task_label, mcp_server=%name, is_connect=e.is_connect(), "MCP upstream request failed");
            return error_response(StatusCode::BAD_GATEWAY, "MCP upstream request failed");
        }},
    };
    build_mcp_response(upstream, &grant, &config, request_id, local_errors).await
}

async fn build_mcp_response(
    upstream: reqwest::Response,
    grant: &Grant,
    config: &McpGrantConfig,
    request_id: serde_json::Value,
    local_errors: Vec<serde_json::Value>,
) -> Response<Body> {
    if upstream.status().as_u16() == 401 {
        grant.usage.mcp_auth_failures.fetch_add(1, Ordering::SeqCst);
        let body = jsonrpc_error(&request_id, -32001, "MCP upstream authentication failed").to_string();
        return Response::builder().status(StatusCode::BAD_GATEWAY)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body)).unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream.headers().get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let mut builder = Response::builder().status(status);
    for (n, v) in upstream.headers() {
        let lower = n.as_str();
        if is_hop(lower) || lower == "www-authenticate" || lower == "content-length" {
            continue;
        }
        builder = builder.header(n, v);
    }
    if content_type.contains("text/event-stream") {
        let cfg = SseTransformConfig::new(config.name.clone(), config.transport, config.endpoint_url.clone(), config.allowed_tools.clone(), Arc::clone(&grant.sse_endpoints));
        let cancel = grant.usage.cancel.clone();
        let stream = futures_util::stream::unfold((upstream.bytes_stream(), SseFrameTransformer::new(cfg), cancel), |(mut s, mut t, c)| async move {
            tokio::select! {
                () = c.cancelled() => None,
                item = s.next() => match item {
                    Some(Ok(chunk)) => match t.feed(&chunk) {
                        Ok(out) => Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(out)), (s, t, c))),
                        Err(_) => None,
                    },
                    Some(Err(e)) => Some((Err(std::io::Error::other(e.to_string())), (s, t, c))),
                    None => match t.finish() {
                        Ok(out) if !out.is_empty() => Some((Ok(axum::body::Bytes::from(out)), (s, SseFrameTransformer::new(SseTransformConfig::new(String::new(), McpTransport::Http, url::Url::parse("https://invalid.invalid/").unwrap_or_else(|_| unreachable!()), None, Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())))), c))),
                        _ => None,
                    },
                },
            }
        });
        return builder.body(Body::from_stream(stream)).unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "MCP response build failed"));
    }
    // Bounded JSON (or other) response.
    let mut stream = upstream.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else { return error_response(StatusCode::BAD_GATEWAY, "MCP upstream read failed"); };
        if buf.len() + chunk.len() > MAX_MCP_RESPONSE_BYTES {
            return error_response(StatusCode::BAD_GATEWAY, "MCP upstream response too large");
        }
        buf.extend_from_slice(&chunk);
    }
    if (content_type.contains("json") || !buf.is_empty())
        && let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&buf)
    {
        let transformed = match &mut v {
            serde_json::Value::Array(items) => {
                let mut out = Vec::new();
                for i in items.drain(..) {
                    if let Some(t) = transform_jsonrpc_value(&i, config.allowed_tools.as_ref()) { out.push(t); }
                }
                serde_json::Value::Array(out)
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) | serde_json::Value::String(_) | serde_json::Value::Object(_) => transform_jsonrpc_value(&v, config.allowed_tools.as_ref()).unwrap_or(serde_json::Value::Null),
        };
        let mut v = transformed;
        if !local_errors.is_empty() {
            let mut arr = match v {
                serde_json::Value::Array(a) => a,
                serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) | serde_json::Value::String(_) | serde_json::Value::Object(_) => vec![v],
            };
            arr.extend(local_errors);
            v = serde_json::Value::Array(arr);
        }
        return builder
            .body(Body::from(serde_json::to_vec(&v).unwrap_or_default()))
            .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "MCP response build failed"));
    }
    builder.body(Body::from(buf)).unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "MCP response build failed"))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreflightError {
    #[error("MCP preflight failed (non-retryable): {0}")]
    NonRetryable(String),
    #[error("MCP preflight failed (retryable): {0}")]
    Retryable(String),
}

impl PreflightError {
    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(self, Self::Retryable(_))
    }
}

fn classify_status(status: u16) -> Result<(), PreflightError> {
    match status {
        200..=299 => Ok(()),
        401 | 403 | 400 | 404 | 405 | 406 | 415 | 422 => {
            Err(PreflightError::NonRetryable(format!("upstream status {status}")))
        }
        429 | 500..=599 => Err(PreflightError::Retryable(format!("upstream status {status}"))),
        _ => Err(PreflightError::NonRetryable(format!("upstream status {status}"))),
    }
}

/// Host-side readiness probe run before `bwrap` (10s, cancellable).
/// # Errors
/// Classified [`PreflightError`] (401/403 and protocol 4xx non-retryable).
pub async fn preflight_check_mcp_server(
    client: &reqwest::Client,
    config: &McpGrantConfig,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(), PreflightError> {
    let fut = async {
        match config.transport {
            McpTransport::Http => {
                let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"factory-preflight","version":env!("CARGO_PKG_VERSION")}}});
                let resp = client.post(config.endpoint_url.clone())
                    .header(axum::http::header::ACCEPT, "application/json, text/event-stream")
                    .headers(build_mcp_upstream_headers(&HeaderMap::new(), config.bearer_value()))
                    .body(body.to_string()).send().await
                    .map_err(|e| PreflightError::Retryable(e.to_string()))?;
                let status = resp.status().as_u16();
                if let Some(session) = resp.headers().get("mcp-session-id").cloned() {
                    // Best-effort cleanup; stateless servers may 405/404.
                    let _cleanup_result: Result<_, reqwest::Error> = client.delete(config.endpoint_url.clone()).header("mcp-session-id", session).send().await;
                }
                classify_status(status)
            }
            McpTransport::Sse => {
                let resp = client.get(config.endpoint_url.clone())
                    .headers(build_mcp_upstream_headers(&HeaderMap::new(), config.bearer_value()))
                    .header(axum::http::header::ACCEPT, "text/event-stream").send().await
                    .map_err(|e| PreflightError::Retryable(e.to_string()))?;
                classify_status(resp.status().as_u16())?;
                let ct = resp.headers().get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
                if !ct.contains("text/event-stream") {
                    return Err(PreflightError::NonRetryable("SSE endpoint did not return text/event-stream".to_owned()));
                }
                let endpoints = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
                let cfg = SseTransformConfig::new(config.name.clone(), config.transport, config.endpoint_url.clone(), config.allowed_tools.clone(), Arc::clone(&endpoints));
                let mut t = SseFrameTransformer::new(cfg);
                let mut s = resp.bytes_stream();
                while let Some(chunk) = s.next().await {
                    let chunk = chunk.map_err(|e| PreflightError::Retryable(e.to_string()))?;
                    t.feed(&chunk).map_err(|e| PreflightError::NonRetryable(e.to_string()))?;
                    if !endpoints.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty() {
                        return Ok(());
                    }
                }
                Err(PreflightError::NonRetryable("SSE stream ended before endpoint event".to_owned()))
            }
        }
    };
    tokio::select! {
        () = cancel.cancelled() => Err(PreflightError::Retryable("cancelled".to_owned())),
        r = tokio::time::timeout(std::time::Duration::from_secs(10), fut) => r.map_err(|_| PreflightError::Retryable("timeout".to_owned()))?,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> HashSet<String> {
        ["read".to_owned()].into_iter().collect()
    }

    #[test]
    fn policy_disallowed_request_notification_and_tools_call() {
        let allowed_tools = allowed();
        let req = serde_json::json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":{}});
        assert_eq!(evaluate_client_payload(&req, Some(&allowed_tools), "t", "s"),
            PolicyAction::Local(vec![jsonrpc_error(&serde_json::json!(7), -32601, "MCP method not allowed by Factory policy")]));
        let notif = serde_json::json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"});
        assert_eq!(evaluate_client_payload(&notif, Some(&allowed_tools), "t", "s"), PolicyAction::Local(Vec::new()));
        let denied = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write"}});
        assert!(matches!(evaluate_client_payload(&denied, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v[0]["error"]["code"] == -32003));
        let bad = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        assert!(matches!(evaluate_client_payload(&bad, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v[0]["error"]["code"] == -32602));
        let ok = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}});
        assert!(matches!(evaluate_client_payload(&ok, Some(&allowed_tools), "t", "s"), PolicyAction::Forward { .. }));
        let batch = serde_json::json!([{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":2,"method":"prompts/get"}]);
        assert!(matches!(evaluate_client_payload(&batch, Some(&allowed_tools), "t", "s"), PolicyAction::Local(v) if v.len() == 1));
    }

    #[test]
    fn route_parser_rejects_tricks() {
        assert!(parse_mcp_route("/mcp/github").is_some());
        assert!(parse_mcp_route("/mcp/github/messages/abc").is_some());
        for bad in ["/mcp/%2e", "/mcp/../x", "/mcp/a/b/c", "/mcp//", "/mcp/a\\b"] {
            assert!(parse_mcp_route(bad).is_none(), "{bad}");
        }
        assert!(matches!(classify_status(401), Err(PreflightError::NonRetryable(_))));
        assert!(matches!(classify_status(400), Err(PreflightError::NonRetryable(_))));
        assert!(matches!(classify_status(429), Err(PreflightError::Retryable(_))));
        assert!(matches!(classify_status(503), Err(PreflightError::Retryable(_))));
    }
}
