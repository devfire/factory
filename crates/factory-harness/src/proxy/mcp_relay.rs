//! MCP admission and upstream response relay (bounded JSON or SSE).
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header::CONTENT_TYPE};
use futures_util::StreamExt as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use url::Url;

use super::grant::{Grant, McpGrantConfig};
use super::mcp::{is_hop, jsonrpc_error};
use super::mcp_client::McpHttpClient;
use super::mcp_sse::{
    SseFrameTransformer, SseTransformConfig, SseTransformError, collect_server_request_answers,
    transform_jsonrpc_payload,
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
    /// Client used to POST answers to dropped server->client requests
    /// back upstream (issue #517).
    pub(super) client: Arc<McpHttpClient>,
    pub(super) upstream_url: Url,
    /// Upstream headers (auth, session negotiation) for answer POSTs.
    pub(super) answer_headers: HeaderMap,
    /// Legacy SSE `messages` post: local denials must be answered with
    /// a 4xx, not in the POST body the client ignores (issue #518).
    pub(super) is_messages: bool,
}

/// Everything needed to POST a JSON-RPC response upstream.
#[derive(Clone)]
pub(super) struct UpstreamAnswerer {
    client: Arc<McpHttpClient>,
    url: Url,
    headers: HeaderMap,
    session: Option<HeaderValue>,
}

impl UpstreamAnswerer {
    /// Best-effort POST of `answers`; failures are logged, never surfaced
    /// to the sandbox client (the answer is defense-in-depth behind
    /// stripped initialize capabilities).
    async fn post(&self, answers: Vec<serde_json::Value>) {
        if answers.is_empty() {
            return;
        }
        let body = if answers.len() == 1 {
            answers.into_iter().next().unwrap_or_default().to_string()
        } else {
            serde_json::Value::Array(answers).to_string()
        };
        let Ok(rb) = self.client.request(reqwest::Method::POST, self.url.clone()) else {
            return;
        };
        let mut rb = rb
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(
                axum::http::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .body(body);
        if let Some(session) = &self.session {
            rb = rb.header("mcp-session-id", session.clone());
        }
        if let Err(e) = tokio::time::timeout(Duration::from_secs(5), rb.send()).await {
            tracing::warn!(error = %e, "MCP upstream answer POST timed out");
        }
    }

    async fn post_to(&self, url: Url, answers: Vec<serde_json::Value>) {
        if url == self.url {
            self.post(answers).await;
        } else {
            let other = Self {
                url,
                ..self.clone()
            };
            other.post(answers).await;
        }
    }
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

/// Status for locally refused requests on a legacy SSE `messages` post
/// (issue #518): denials and disallowed methods are forbidden, every
/// other refusal is a bad request.
fn local_error_status(local: &[serde_json::Value]) -> StatusCode {
    let forbidden = local.iter().any(|v| {
        matches!(
            v.get("error")
                .and_then(|e| e.get("code"))
                .and_then(serde_json::Value::as_i64),
            Some(-32003 | -32601)
        )
    });
    if forbidden {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::BAD_REQUEST
    }
}

pub(super) fn refused_local_response(local: Vec<serde_json::Value>, batch: bool) -> Response<Body> {
    if local.is_empty() {
        return local_response(local, batch);
    }
    let status = local_error_status(&local);
    let body = if batch || local.len() > 1 {
        serde_json::Value::Array(local).to_string()
    } else {
        local
            .into_iter()
            .next()
            .map_or_else(String::new, |v| v.to_string())
    };
    json_response(status, body)
}

fn json_response(status: StatusCode, body: String) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[allow(clippy::too_many_lines)]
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
        client,
        upstream_url,
        answer_headers,
        is_messages,
    } = ctx;
    let session = upstream.headers().get("mcp-session-id").cloned();
    let answerer = UpstreamAnswerer {
        client,
        url: upstream_url,
        headers: answer_headers,
        session,
    };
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
    let content_type_lower = content_type.to_ascii_lowercase();
    if content_type_lower.contains("text/event-stream") {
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
        let body = sse_body(
            upstream,
            cfg,
            grant,
            permit,
            &local_errors,
            pending,
            answerer,
        );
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
        if is_messages {
            return (refused_local_response(local_errors, true), pending);
        }
        return (local_response(local_errors, true), pending);
    }
    if content_type_lower.contains("json") && !buf.is_empty() {
        // Fail closed: a JSON-typed body that does not parse or exceeds
        // the node budget is never relayed raw (the client would
        // interpret it unchecked, or an unbounded tree would OOM the worker).
        let Ok(v) =
            crate::bounded_json::parse_bounded_json(&buf, crate::bounded_json::MAX_JSON_NODES)
        else {
            return (dropped_response(status, &request_id), pending);
        };
        grant.usage.mcp_answered(&config.name, &v);
        // Answer dropped server->client requests upstream so the server
        // does not hang waiting for a reply the client will never see
        // (issue #517).
        let answers = collect_server_request_answers(&v);
        if !answers.is_empty() {
            answerer.post(answers).await;
        }
        let messages_refusal = is_messages && !local_errors.is_empty();
        let refusal_status = local_error_status(&local_errors);
        let Some(v) = merge_json(v, config, local_errors) else {
            return (dropped_response(status, &request_id), pending);
        };
        if messages_refusal {
            // Issue #518: a legacy SSE client ignores the POST body,
            // so surface the denial as a 4xx status instead.
            return (json_response(refusal_status, v.to_string()), pending);
        }
        return (
            builder
                .body(Body::from(serde_json::to_vec(&v).unwrap_or_default()))
                .unwrap_or_else(build_failed),
            pending,
        );
    }
    // Fail closed (issue #516): a successful response that is neither
    // JSON nor SSE is never relayed raw; the client would interpret it
    // unchecked. Error statuses keep the upstream body for diagnostics.
    if status.is_success() && !buf.is_empty() {
        return (dropped_response(status, &request_id), pending);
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
    answerer: UpstreamAnswerer,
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
        answerer,
    );
    let warn = |error: &SseTransformError| {
        tracing::warn!(error = %error, "MCP SSE stream ended by transform failure");
    };
    let events = futures_util::stream::unfold(Some(state), move |state| async move {
        let (mut s, mut t, c, permit, pending, answerer) = state?;
        let next = tokio::select! {
            () = c.cancelled() => return None,
            next = tokio::time::timeout(idle, s.next()) => next,
        };
        match next {
            Ok(Some(Ok(chunk))) => {
                let out = t.feed(&chunk).inspect_err(warn).ok()?;
                // Answer dropped server requests upstream (issue #517)
                // before relaying the (filtered) chunk downstream.
                for (url, answer) in t.take_upstream_answers() {
                    answerer.post_to(url, vec![answer]).await;
                }
                Some((
                    Ok(Bytes::from(out)),
                    Some((s, t, c, permit, pending, answerer)),
                ))
            }
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), None)),
            Ok(None) => {
                let out = t
                    .finish()
                    .inspect_err(warn)
                    .ok()
                    .filter(|out| !out.is_empty())?;
                for (url, answer) in t.take_upstream_answers() {
                    answerer.post_to(url, vec![answer]).await;
                }
                Some((Ok(Bytes::from(out)), None))
            }
            Err(_) => Some((Err(std::io::ErrorKind::TimedOut.into()), None)),
        }
    });
    Body::from_stream(futures_util::stream::iter(preamble).chain(events))
}
