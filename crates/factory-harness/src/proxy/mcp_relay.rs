//! MCP admission and upstream response relay (bounded JSON or SSE).
use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Response, StatusCode, header::CONTENT_TYPE};
use futures_util::StreamExt as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;

use super::grant::{Grant, McpGrantConfig};
use super::mcp::{is_hop, jsonrpc_error};
use super::mcp_sse::{
    SseFrameTransformer, SseTransformConfig, SseTransformError, transform_jsonrpc_payload,
};
use super::mcp_trace::McpPendingGuard;
use super::server::{error_response, has_non_identity_content_encoding};
use super::usage::try_increment_below;

const MAX_MCP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// What relaying one admitted request needs.
pub(super) struct RelayContext<'a> {
    pub(super) grant: &'a Grant,
    pub(super) config: &'a McpGrantConfig,
    /// Concurrency slot, held until the response body is finished.
    pub(super) permit: OwnedSemaphorePermit,
    pub(super) deadline: Instant,
    /// Guard for the forwarded request ids, unless this is a legacy SSE
    /// message post. Returned when the response is not a stream, so the
    /// caller can record an error status; moved into a stream body, so it
    /// settles the ids when the stream ends or is dropped.
    pub(super) pending: Option<McpPendingGuard>,
}

/// Takes a concurrency slot, then counts the request against the cap, so a
/// request refused for concurrency never consumes the request allowance.
pub(super) fn admit(grant: &Grant) -> Result<OwnedSemaphorePermit, Response<Body>> {
    let refuse = |reason| {
        tracing::warn!(task = %grant.task_label, reason, "MCP request refused");
        error_response(StatusCode::TOO_MANY_REQUESTS, reason)
    };
    let permit = Arc::clone(&grant.usage.mcp_slots)
        .try_acquire_owned()
        .map_err(|_| refuse("too many concurrent MCP requests for this task"))?;
    try_increment_below(&grant.usage.mcp_requests, grant.limits.mcp.max_requests)
        .map_err(|_| refuse("MCP request limit exceeded for this task"))?;
    Ok(permit)
}

pub(super) fn local_response(local: Vec<serde_json::Value>, batch: bool) -> Response<Body> {
    if local.is_empty() {
        return Response::builder()
            .status(StatusCode::ACCEPTED)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let body = if batch || local.len() > 1 {
        serde_json::Value::Array(local).to_string()
    } else {
        local
            .into_iter()
            .next()
            .map_or_else(String::new, |v| v.to_string())
    };
    json_response(StatusCode::OK, body)
}

fn json_response(status: StatusCode, body: String) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(super) async fn build_mcp_response(
    upstream: reqwest::Response,
    ctx: RelayContext<'_>,
    request_id: serde_json::Value,
    local_errors: Vec<serde_json::Value>,
) -> (Response<Body>, Option<McpPendingGuard>) {
    let RelayContext {
        grant,
        config,
        permit,
        deadline,
        pending,
    } = ctx;
    if upstream.status().as_u16() == 401 {
        grant.usage.mcp_auth_failures.fetch_add(1, Ordering::SeqCst);
        let body = jsonrpc_error(&request_id, -32001, "MCP upstream authentication failed");
        return (
            json_response(StatusCode::BAD_GATEWAY, body.to_string()),
            pending,
        );
    }
    if has_non_identity_content_encoding(upstream.headers()) {
        return (
            error_response(
                StatusCode::BAD_GATEWAY,
                "MCP upstream returned an unsupported content encoding",
            ),
            pending,
        );
    }
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut builder = Response::builder().status(status);
    for (n, v) in upstream.headers() {
        let lower = n.as_str();
        if is_hop(lower) || lower == "www-authenticate" || lower == "content-length" {
            continue;
        }
        builder = builder.header(n, v);
    }
    let build_failed = |_| error_response(StatusCode::BAD_GATEWAY, "MCP response build failed");
    if content_type.contains("text/event-stream") {
        let cfg = SseTransformConfig::for_server(config, grant.sse_endpoints.clone());
        // A stream takes the guard with it, unless it already reports an
        // error, in which case the ids are errors and there is no stream
        // of answers to wait for.
        let pending = match pending {
            Some(guard) if !status.is_success() => {
                guard.fail("MCP upstream returned an error");
                None
            }
            pending => pending,
        };
        let body = sse_body(upstream, cfg, grant, permit, &local_errors, pending);
        return (builder.body(body).unwrap_or_else(build_failed), None);
    }
    // Bounded JSON (or other) response.
    let read = tokio::select! {
        () = grant.usage.cancel.cancelled() => return (error_response(StatusCode::BAD_GATEWAY, "request cancelled"), pending),
        r = tokio::time::timeout_at(deadline, read_bounded(upstream)) => r,
    };
    let buf = match read {
        Ok(Ok(buf)) => buf,
        Ok(Err(response)) => return (response, pending),
        Err(_) => {
            return (
                error_response(StatusCode::GATEWAY_TIMEOUT, "MCP upstream timed out"),
                pending,
            );
        }
    };
    // A bare acknowledgement of the forwarded items: the denied requests in
    // the same batch still need their answers.
    if buf.is_empty() && status.is_success() && !local_errors.is_empty() {
        return (local_response(local_errors, true), pending);
    }
    if content_type.contains("json") && !buf.is_empty() {
        // Fail closed: a JSON-typed body that does not parse or exceeds
        // the node budget is never relayed raw (the client would
        // interpret it unchecked, or an unbounded tree would OOM the worker).
        let Ok(v) =
            crate::bounded_json::parse_bounded_json(&buf, crate::bounded_json::MAX_JSON_NODES)
        else {
            return (dropped_response(status, &request_id), pending);
        };
        grant.usage.mcp_answered(&config.name, &v);
        let Some(v) = merge_json(v, config, local_errors) else {
            return (dropped_response(status, &request_id), pending);
        };
        return (
            builder
                .body(Body::from(serde_json::to_vec(&v).unwrap_or_default()))
                .unwrap_or_else(build_failed),
            pending,
        );
    }
    (
        builder.body(Body::from(buf)).unwrap_or_else(build_failed),
        pending,
    )
}

async fn read_bounded(upstream: reqwest::Response) -> Result<Vec<u8>, Response<Body>> {
    factory_egress::read_body_capped(upstream, MAX_MCP_RESPONSE_BYTES)
        .await
        .map_err(|err| match err {
            factory_egress::BodyReadError::TooLarge => {
                error_response(StatusCode::BAD_GATEWAY, "MCP upstream response too large")
            }
            factory_egress::BodyReadError::Failed(_) => {
                error_response(StatusCode::BAD_GATEWAY, "MCP upstream read failed")
            }
        })
}

/// Answers a request whose upstream payload was dropped entirely. An upstream
/// error status is kept: the client acts on it (404 means an expired session).
fn dropped_response(status: StatusCode, request_id: &serde_json::Value) -> Response<Body> {
    if status.is_success() && request_id.is_null() {
        return local_response(Vec::new(), false);
    }
    let status = if status.is_success() {
        StatusCode::BAD_GATEWAY
    } else {
        status
    };
    let body = jsonrpc_error(request_id, -32603, "MCP upstream sent no usable response");
    json_response(status, body.to_string())
}

/// Sanitizes the upstream payload and appends the locally produced errors.
/// Returns `None` when nothing is left to relay.
fn merge_json(
    value: serde_json::Value,
    config: &McpGrantConfig,
    local_errors: Vec<serde_json::Value>,
) -> Option<serde_json::Value> {
    let sanitized = transform_jsonrpc_payload(value, config.allowed_tools.as_ref());
    if local_errors.is_empty() {
        return sanitized;
    }
    let mut merged = match sanitized {
        Some(serde_json::Value::Array(items)) => items,
        Some(single) => vec![single],
        None => Vec::new(),
    };
    merged.extend(local_errors);
    Some(serde_json::Value::Array(merged))
}

/// Local errors first, then the sanitized upstream events. The stream ends
/// on cancellation, on a transform failure or after `idle_timeout` of
/// silence; ending it releases `permit`.
fn sse_body(
    upstream: reqwest::Response,
    cfg: SseTransformConfig,
    grant: &Grant,
    permit: OwnedSemaphorePermit,
    local_errors: &[serde_json::Value],
    pending: Option<McpPendingGuard>,
) -> Body {
    let idle: Duration = grant.limits.mcp.idle_timeout;
    let preamble = local_errors.iter().fold(String::new(), |mut out, e| {
        for part in ["event: message\ndata: ", &e.to_string(), "\n\n"] {
            out.push_str(part);
        }
        out
    });
    let preamble = (!preamble.is_empty()).then(|| Ok::<_, std::io::Error>(Bytes::from(preamble)));
    let state = (
        upstream.bytes_stream(),
        SseFrameTransformer::new(cfg).observing(Arc::clone(&grant.usage)),
        grant.usage.cancel.clone(),
        permit,
        pending,
    );
    let warn = |error: &SseTransformError| {
        tracing::warn!(error = %error, "MCP SSE stream ended by transform failure");
    };
    let events = futures_util::stream::unfold(Some(state), move |state| async move {
        let (mut s, mut t, c, permit, pending) = state?;
        let next = tokio::select! {
            () = c.cancelled() => return None,
            next = tokio::time::timeout(idle, s.next()) => next,
        };
        match next {
            Ok(Some(Ok(chunk))) => {
                let out = t.feed(&chunk).inspect_err(warn).ok()?;
                Some((Ok(Bytes::from(out)), Some((s, t, c, permit, pending))))
            }
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), None)),
            Ok(None) => {
                let out = t
                    .finish()
                    .inspect_err(warn)
                    .ok()
                    .filter(|out| !out.is_empty())?;
                Some((Ok(Bytes::from(out)), None))
            }
            Err(_) => Some((Err(std::io::ErrorKind::TimedOut.into()), None)),
        }
    });
    Body::from_stream(futures_util::stream::iter(preamble).chain(events))
}
