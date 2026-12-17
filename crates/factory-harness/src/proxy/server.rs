use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use factory_core::model::CostUsd;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::ProxyState;
use super::connect::handle_connect;
use super::grant::authenticate;
use super::provider::Provider;
use super::response::pump_body;
use super::usage::InFlightGuard;

/// Maximum LLM request body the proxy buffers to inspect the `model` field.
/// Deliberate hard cap: LLM contexts can be a few MiB, not tens of MiB.
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn error_response(status: StatusCode, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "error": { "message": message, "type": "proxy_error" }
    });
    Response::builder()
        .status(status)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(crate) async fn handle_request(
    State(state): State<Arc<ProxyState>>,
    req: Request<Body>,
) -> Response<Body> {
    process_request(state, None, req).await
}

/// Shared request path for the loopback listener (token-authenticated) and
/// per-task Unix sockets (`preauth` = the socket's grant digest).
pub(crate) async fn process_request(
    state: Arc<ProxyState>,
    preauth: Option<[u8; 32]>,
    req: Request<Body>,
) -> Response<Body> {
    if req.method() == Method::CONNECT {
        return handle_connect(state, preauth, req).await;
    }
    // Only CONNECT tunnels and origin-form provider routes are served.
    // Plain-HTTP forward-proxy requests (absolute-URI, e.g.
    // `GET http://example.com/...`) are refused, never relayed.
    if req.uri().scheme().is_some() || req.uri().authority().is_some() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "forward-proxy requests are not supported; use CONNECT",
        );
    }
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    // Reject encoded or traversal path tricks outright (`%2f`, `%2e`, `..`,
    // backslashes): routes are matched exactly below, never joined blindly.
    if path.contains('%') || path.contains('\\') {
        return error_response(StatusCode::NOT_FOUND, "route not allowed");
    }
    let mut segments = path.splitn(3, '/');
    let _ = segments.next();
    let Some(provider) = segments.next().and_then(Provider::from_segment) else {
        return error_response(StatusCode::NOT_FOUND, "unknown provider");
    };
    let rest = segments.next().unwrap_or("").to_owned();
    if rest.split('/').any(|seg| seg == ".." || seg == ".")
        || !provider.route_allowed(&parts.method, &rest, parts.uri.query())
    {
        return error_response(StatusCode::NOT_FOUND, "route not allowed");
    }
    let Some(config) = state.configs.get(&provider) else {
        return error_response(StatusCode::NOT_FOUND, "provider not configured");
    };

    // Authenticate + authorize the ephemeral token (or the task socket's
    // implicit grant). The grant is cloned out under a short std Mutex; the
    // guard is never held across an await.
    let grant = match authenticate(&state, preauth, &parts.headers) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    if !grant.providers.contains(&provider) {
        return error_response(StatusCode::FORBIDDEN, "provider not allowed for this task");
    }

    // Hard v1 caps: request count + concurrency (body size is enforced by
    // the bounded read below). USD budget here is soft/post-hoc: it only
    // reflects proxy-known cost observed from completed responses so far.
    if grant.budget_usd > CostUsd::ZERO && grant.usage.snapshot().known_cost_usd > grant.budget_usd
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "run budget exceeded (proxy-known cost)",
        );
    }
    let request_no = grant.usage.requests.fetch_add(1, Ordering::SeqCst) + 1;
    if request_no > grant.limits.max_requests {
        tracing::warn!(
            task = %grant.task_label,
            requests = request_no,
            "credential proxy refused request over grant request-count cap"
        );
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "request limit exceeded for this task",
        );
    }
    let Some(in_flight) = InFlightGuard::try_acquire(&grant.usage, grant.limits.max_concurrent)
    else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent requests for this task",
        );
    };

    let body_bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let body_json: Option<serde_json::Value> = if body_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&body_bytes).ok()
    };
    // Model allowlist applies to generation requests (which carry a model);
    // discovery GETs have no model and are allowed under any valid grant.
    // The request model is also what the response pump prices usage by.
    let request_model = provider.request_model(&rest, body_json.as_ref());
    if let Some(model) = &request_model
        && let Some(allowed) = &grant.allowed_model
        && model != allowed
    {
        tracing::warn!(
            provider = provider.segment(),
            task = %grant.task_label,
            "credential proxy rejected non-allowlisted model"
        );
        return error_response(StatusCode::FORBIDDEN, "model not allowed for this task");
    }

    // Build the upstream request: fixed origin + allowlisted path, real key
    // injected, sandbox credential headers consumed, hop-by-hop headers cut.
    let mut url = config.upstream_base.clone();
    url.set_path(&format!("{}/{}", url.path().trim_end_matches('/'), rest));
    let query = parts.uri.query().map(|q| {
        q.split('&')
            .filter(|pair| !pair.starts_with("key=") && *pair != "key")
            .collect::<Vec<_>>()
            .join("&")
    });
    url.set_query(query.as_deref().filter(|q| !q.is_empty()));

    let mut upstream_headers = HeaderMap::new();
    for (name, value) in &parts.headers {
        let lower = name.as_str();
        if Provider::is_credential_header(lower)
            || matches!(
                lower,
                "host" | "content-length" | "connection" | "transfer-encoding"
            )
        {
            continue;
        }
        upstream_headers.insert(name.clone(), value.clone());
    }
    provider.inject_auth(&mut upstream_headers, &config.api_key);

    let method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported method"),
    };
    // In-flight cancellation: dropping the TokenGuard (task end, cancel, or
    // deadline) aborts the upstream send immediately.
    let send = state
        .client
        .request(method, url)
        .headers(upstream_headers)
        .body(body_bytes)
        .send();
    let upstream = tokio::select! {
        () = grant.usage.cancel.cancelled() => {
            return error_response(
                StatusCode::from_u16(499).unwrap_or(StatusCode::BAD_GATEWAY),
                "request cancelled",
            );
        }
        sent = send => match sent {
            Ok(r) => r,
            Err(err) => {
                // Sanitized: never echo upstream URLs/headers (which could
                // carry credentials or internal endpoints) to the sandbox.
                tracing::warn!(
                    provider = provider.segment(),
                    task = %grant.task_label,
                    is_timeout = err.is_timeout(),
                    is_connect = err.is_connect(),
                    "credential proxy upstream request failed"
                );
                return error_response(StatusCode::BAD_GATEWAY, "upstream request failed");
            }
        },
    };

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    tracing::info!(
        provider = provider.segment(),
        task = %grant.task_label,
        status = status.as_u16(),
        "credential proxy forwarded LLM request"
    );
    let mut builder = Response::builder().status(status);
    for (name, value) in upstream.headers() {
        let lower = name.as_str();
        if matches!(lower, "content-length" | "connection" | "transfer-encoding") {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(pump_body(
            upstream,
            Arc::clone(&grant.usage),
            provider,
            request_model,
            in_flight,
        ))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "failed to build response"))
}
