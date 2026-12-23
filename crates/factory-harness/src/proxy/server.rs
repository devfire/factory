use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::ProxyState;
use super::egress::handle_connect;
use super::grant::{ConnectionPermitSlot, Grant, grant_for};
use super::usage::{InFlightGuard, try_increment_below};
use super::provider::{BedrockAuth, Provider, ProviderConfig};
use super::response::pump_body;

/// Maximum LLM request body the proxy buffers to inspect the `model` field.
/// Deliberate hard cap: LLM contexts can be a few MiB, not tens of MiB.
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

fn parts_uri_is_mcp(req: &Request<Body>) -> bool {
    req.uri().path().starts_with("/mcp/")
}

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

/// RFC 9110 hop-by-hop headers: meaningful only to one transport hop, so
/// they must never be forwarded to the upstream (or relayed back).
fn is_hop_by_hop_header(name: &str) -> bool {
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

/// Header names listed inside Connection are hop-by-hop too (RFC 9110
/// section 7.6.1); collect them lowercased so the forward loop strips them.
fn connection_header_names(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

/// Percent-decodes a query key name for comparison only (never re-encoded
/// or forwarded), so encoded spellings of key cannot slip through.
fn decoded_query_key(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = match (bytes.get(i), bytes.get(i + 1), bytes.get(i + 2)) {
            (Some(b'%'), Some(&hi), Some(&lo)) => {
                match ((hi as char).to_digit(16), (lo as char).to_digit(16)) {
                    (Some(hi), Some(lo)) => u8::try_from(hi * 16 + lo).ok(),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(byte) = decoded {
            out.push(byte);
            i += 3;
        } else if let Some(&byte) = bytes.get(i) {
            out.push(byte);
            i += 1;
        } else {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Query string with every key parameter removed, case- and
/// percent-encoding-insensitively (KEY= and %6bey= both strip).
fn strip_api_key_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let raw_key = pair.split('=').next().unwrap_or(pair);
            !decoded_query_key(raw_key).eq_ignore_ascii_case("key")
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("&"))
}

/// Fail-closed model allowlist for POST generation routes on non-Google
/// providers (Google carries the model in the path, checked separately).
/// Returns None when every requested model is allowlisted, otherwise the
/// rejection status: 400 when no usable model was supplied (invalid JSON,
/// missing/null/non-string model, or a malformed models array) and 403 when
/// a supplied model is not allowlisted. `OpenRouter`'s models fallback array
/// is validated entry by entry.
fn allowlist_rejection(body_json: Option<&serde_json::Value>, allowed: &str) -> Option<StatusCode> {
    let Some(object) = body_json.and_then(serde_json::Value::as_object) else {
        return Some(StatusCode::BAD_REQUEST);
    };
    let mut models: Vec<&str> = Vec::new();
    if let Some(model) = object.get("model") {
        match model.as_str() {
            Some(model) if !model.is_empty() => models.push(model),
            _ => return Some(StatusCode::BAD_REQUEST),
        }
    }
    if let Some(models_field) = object.get("models") {
        let Some(entries) = models_field.as_array() else {
            return Some(StatusCode::BAD_REQUEST);
        };
        if entries.is_empty() {
            return Some(StatusCode::BAD_REQUEST);
        }
        for entry in entries {
            match entry.as_str() {
                Some(model) if !model.is_empty() => models.push(model),
                _ => return Some(StatusCode::BAD_REQUEST),
            }
        }
    }
    if models.is_empty() {
        return Some(StatusCode::BAD_REQUEST);
    }
    (!models.iter().all(|model| *model == allowed)).then_some(StatusCode::FORBIDDEN)
}

/// Builds upstream request headers: strips credential, hop-by-hop,
/// `accept-encoding`, and `OpenAI` org/project headers, then injects the
/// real provider credential.
pub(crate) fn build_upstream_headers(
    headers: &HeaderMap,
    provider: Provider,
    config: &ProviderConfig,
) -> HeaderMap {
    let connection_headers = connection_header_names(headers);
    let mut upstream_headers = HeaderMap::new();
    for (name, value) in headers {
        let lower = name.as_str();
        if Provider::is_credential_header(lower)
            || is_hop_by_hop_header(lower)
            || lower == "accept-encoding"
            || connection_headers.iter().any(|listed| listed == lower)
            || matches!(lower, "openai-organization" | "openai-project")
            // Sandbox-supplied `x-amz-*` must never ride unsigned into a
            // SigV4-signed Bedrock request: `sigv4_sign_headers` skips
            // them all, so stripping here is the only thing keeping them
            // out of the signed request.
            || (provider == Provider::Bedrock && lower.starts_with("x-amz-"))
        {
            continue;
        }
        upstream_headers.append(name.clone(), value.clone());
    }
    // Explicitly advertise only identity encoding: omitting
    // `Accept-Encoding` (RFC 9110 12.5.3) would still permit upstream
    // compressing, which this client cannot decompress or price.
    upstream_headers.insert(
        axum::http::header::ACCEPT_ENCODING,
        axum::http::HeaderValue::from_static("identity"),
    );
    provider.inject_auth(&mut upstream_headers, &config.api_key);
    upstream_headers
}

/// SigV4-signs a Bedrock request in-place with the grant's federated credentials.
fn sign_bedrock_request(
    method: &Method,
    url: &url::Url,
    upstream_headers: &mut HeaderMap,
    body_bytes: &[u8],
    bedrock: &BedrockAuth,
) {
    let header_pairs: Vec<(String, String)> = upstream_headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let now: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
    let signed = factory_core::llm_bedrock::sigv4_sign_headers(
        method.as_str(),
        url,
        &header_pairs,
        body_bytes,
        &bedrock.caller_credentials(),
        &bedrock.region,
        "bedrock",
        now,
    );
    for (name, value) in signed {
        if let (Ok(header_name), Ok(header_value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(&value),
        ) {
            upstream_headers.insert(header_name, header_value);
        }
    }
}

/// Reads the request body under a 30s slowloris timeout, parses it as
/// JSON when possible, and forwards exactly what was validated:
/// re-serializing the parsed body collapses duplicate JSON keys
/// (last-key-wins in the parser) so a first-key-wins upstream cannot see
/// a different `model` than the allowlist checked. Non-JSON bodies are
/// forwarded raw (and are rejected by `enforce_model_allowlist` on
/// allowlisted POST routes).
async fn read_validated_body(
    body: Body,
) -> Result<(axum::body::Bytes, Option<serde_json::Value>), Response<Body>> {
    // Slowloris body trickle: bound the buffered body read (30s) in
    // addition to the byte cap; `to_bytes` alone waits indefinitely for a
    // client that never finishes its body.
    let body_result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        to_bytes(body, MAX_REQUEST_BODY_BYTES),
    )
    .await;
    let Ok(Ok(body_bytes)) = body_result else {
        return Err(error_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"));
    };
    let body_json: Option<serde_json::Value> = if body_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&body_bytes).ok()
    };
    let body_bytes: axum::body::Bytes = match &body_json {
        Some(json) => match serde_json::to_vec(json) {
            Ok(serialized) => axum::body::Bytes::from(serialized),
            Err(_) => {
                return Err(error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to serialize validated request body",
                ));
            }
        },
        None => body_bytes,
    };
    Ok((body_bytes, body_json))
}

/// Builds the fixed-origin upstream URL and headers for a provider
/// route: allowlisted path, real key injected, sandbox credential
/// headers consumed, hop-by-hop headers cut, and Bedrock requests
/// SigV4-signed with the grant's federated credentials (the signature
/// covers method, URL incl. query, headers, and body hash, so it can
/// only be computed per request).
fn build_upstream_target(
    provider: Provider,
    config: &ProviderConfig,
    parts: &axum::http::request::Parts,
    rest: &str,
    body_bytes: &[u8],
) -> Result<(url::Url, HeaderMap), Response<Body>> {
    let mut url = config.upstream_base.clone();
    url.set_path(&format!("{}/{}", url.path().trim_end_matches('/'), rest));
    url.set_query(strip_api_key_query(parts.uri.query()).as_deref());
    let mut upstream_headers = build_upstream_headers(&parts.headers, provider, config);
    if provider == Provider::Bedrock {
        let Some(bedrock) = &config.bedrock else {
            return Err(error_response(StatusCode::BAD_GATEWAY, "provider not configured"));
        };
        sign_bedrock_request(
            &parts.method,
            &url,
            &mut upstream_headers,
            body_bytes,
            bedrock,
        );
    }
    Ok((url, upstream_headers))
}
/// Request path for per-task Unix sockets only. The socket's grant
/// (`digest`) implicitly authenticates every connection on it; there is no
/// token-header auth and no shared TCP listener.
pub(crate) async fn process_request(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    req: Request<Body>,
    permit_slot: Option<ConnectionPermitSlot>,
) -> Response<Body> {
    if req.method() == Method::CONNECT {
        return handle_connect(state, digest, req, permit_slot).await;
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
    // MCP routes are served before provider routes.
    if parts_uri_is_mcp(&req) {
        return super::mcp::handle_mcp_request(state, digest, req).await;
    }
    let (parts, body) = req.into_parts();
    let (provider, rest) = match parse_provider_route(&parts) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    // Authorize the task socket's implicit grant. The grant is cloned out
    // under a short std Mutex; the guard is never held across an await.
    let grant = match grant_for(&state, &digest) {
        Ok(g) => g,
        Err(error_resp) => return error_resp,
    };
    if !grant.providers.contains(&provider) {
        return error_response(StatusCode::FORBIDDEN, "provider not allowed for this task");
    }
    // Per-grant materialized credential (issue #52 Phase 2): the config
    // lives on the grant, never in worker-global proxy state.
    let Some(config) = grant.provider_configs.get(&provider) else {
        return error_response(StatusCode::NOT_FOUND, "provider not configured");
    };

    let in_flight = match acquire_grant_slot(&grant) {
        Ok(guard) => guard,
        Err(err_resp) => return err_resp,
    };

    let (body_bytes, body_json) = match read_validated_body(body).await {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let request_model = provider.request_model(&rest, body_json.as_ref());
    if let Err(err_resp) = enforce_model_allowlist(
        provider,
        &parts.method,
        request_model.as_deref(),
        body_json.as_ref(),
        &grant,
    ) {
        return err_resp;
    }

    let (url, upstream_headers) =
        match build_upstream_target(provider, config, &parts, &rest, &body_bytes) {
            Ok(target) => target,
            Err(err_resp) => return err_resp,
        };

    let Ok(method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported method");
    };
    // In-flight cancellation: dropping the TokenGuard (task end, cancel, or
    // deadline) aborts the upstream send immediately.
    let send_fut = state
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
        sent = send_fut => match sent {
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

    let expect_usage = provider.expects_usage(&parts.method, &rest);
    build_upstream_response(
        upstream,
        &grant,
        provider,
        request_model,
        expect_usage,
        in_flight,
    )
}

fn build_upstream_response(
    upstream: reqwest::Response,
    grant: &Grant,
    provider: Provider,
    request_model: Option<String>,
    expect_usage: bool,
    in_flight: InFlightGuard,
) -> Response<Body> {
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    // Fail closed on a non-identity Content-Encoding (including non-UTF-8
    // header values) despite requesting identity: relaying compressed bytes
    // would corrupt the sandbox stream and silently record $0 (reqwest here
    // cannot decompress).
    let non_identity_encoding = upstream
        .headers()
        .get_all(axum::http::header::CONTENT_ENCODING)
        .iter()
        .any(|value| {
            value.to_str().map_or(true, |raw| {
                !raw.split(',').all(|enc| {
                    let enc = enc.trim();
                    enc.is_empty() || enc.eq_ignore_ascii_case("identity")
                })
            })
        });
    if non_identity_encoding {
        grant.usage.cost_unknown.store(true, Ordering::SeqCst);
        return error_response(
            StatusCode::BAD_GATEWAY,
            "upstream returned an unsupported content encoding",
        );
    }
    let connection_headers = connection_header_names(upstream.headers());
    tracing::info!(
        provider = provider.segment(),
        task = %grant.task_label,
        status = status.as_u16(),
        "credential proxy forwarded LLM request"
    );
    let mut builder = Response::builder().status(status);
    for (name, value) in upstream.headers() {
        if is_hop_by_hop_header(name.as_str())
            || name.as_str() == "content-encoding"
            || connection_headers
                .iter()
                .any(|listed| listed == name.as_str())
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    let expect_usage = status.is_success() && expect_usage;
    builder
        .body(pump_body(
            upstream,
            Arc::clone(&grant.usage),
            provider,
            request_model,
            expect_usage,
            in_flight,
        ))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "failed to build response"))
}

fn parse_provider_route(
    parts: &axum::http::request::Parts,
) -> Result<(Provider, String), Response<Body>> {
    let path = parts.uri.path();
    // Reject encoded or traversal path tricks outright (`%2f`, `%2e`, `..`,
    // backslashes): routes are matched exactly below, never joined blindly.
    if path.contains('%') || path.contains('\\') {
        return Err(error_response(StatusCode::NOT_FOUND, "route not allowed"));
    }
    let mut segments = path.splitn(3, '/');
    let _ = segments.next();
    let Some(provider) = segments.next().and_then(Provider::from_segment) else {
        return Err(error_response(StatusCode::NOT_FOUND, "unknown provider"));
    };
    let rest = segments.next().unwrap_or("").to_owned();
    if rest.split('/').any(|seg| seg == ".." || seg == ".")
        || !provider.route_allowed(&parts.method, &rest, parts.uri.query())
    {
        return Err(error_response(StatusCode::NOT_FOUND, "route not allowed"));
    }
    Ok((provider, rest))
}

fn acquire_grant_slot(grant: &Grant) -> Result<InFlightGuard, Response<Body>> {
    // Hard v1 caps: request count + concurrency (body size is enforced by
    // the bounded read). USD budget here is soft/post-hoc: it only reflects
    // proxy-known cost observed from completed responses so far. `>=` (not
    // `>`): a request arriving exactly at budget is refused, and a zero
    // budget is *no* budget (fail closed), never unlimited.
    if grant.usage.snapshot().known_cost_usd >= grant.budget_usd {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "run budget exceeded (proxy-known cost)",
        ));
    }
    // Acquire the concurrency slot before reserving a request slot so a
    // request rejected by `max_concurrent` never consumes `requests`.
    let in_flight = InFlightGuard::try_acquire(&grant.usage, grant.limits.max_concurrent)
        .ok_or_else(|| {
            error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent requests for this task",
            )
        })?;
    // Atomically reserve a request slot only when strictly below
    // `max_requests` and without overflowing `u64::MAX`: rejected requests
    // never inflate `requests`, and `in_flight` drops automatically on error.
    if let Err(current) = try_increment_below(&grant.usage.requests, grant.limits.max_requests) {
        tracing::warn!(
            task = %grant.task_label,
            requests = current,
            "credential proxy refused request over grant request-count cap"
        );
        return Err(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "request limit exceeded for this task",
        ));
    }
    Ok(in_flight)
}

fn enforce_model_allowlist(
    provider: Provider,
    method: &Method,
    request_model: Option<&str>,
    body_json: Option<&serde_json::Value>,
    grant: &Grant,
) -> Result<(), Response<Body>> {
    // Model allowlist applies to generation requests (which carry a model);
    // discovery GETs have no model and are allowed under any valid grant.
    // Fail closed: a POST generation route under a model grant must prove
    // every requested model (model, or each models fallback entry) is the
    // allowlisted one; missing or malformed models are rejected, never
    // forwarded unchecked. Google carries the model in the path instead.
    let Some(allowed) = &grant.allowed_model else {
        return Ok(());
    };
    let rejection = if provider == Provider::Google || *method != Method::POST {
        request_model
            .is_some_and(|model| model != allowed)
            .then_some(StatusCode::FORBIDDEN)
    } else {
        allowlist_rejection(body_json, allowed)
    };
    if let Some(status) = rejection {
        tracing::warn!(
            provider = provider.segment(),
            task = %grant.task_label,
            "credential proxy rejected request under model allowlist"
        );
        return Err(error_response(status, "model not allowed for this task"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::usage::{GrantLimits, GrantUsage, McpLimits};
    use factory_core::model::CostUsd;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    fn test_grant(limits: GrantLimits) -> Grant {
        Grant {
            providers: vec![Provider::OpenAi],
            provider_configs: HashMap::new(),
            allowed_model: None,
            budget_usd: CostUsd::try_from_micros(1_000_000).unwrap(),
            egress_hosts: Vec::new(),
            mcp_servers: HashMap::new(),
            sse_endpoints: Arc::new(std::sync::Mutex::new(HashMap::new())),
            limits,
            usage: Arc::new(GrantUsage::new(&limits)),
            expires_at: Instant::now() + Duration::from_secs(60),
            task_label: "test-task".to_owned(),
        }
    }

    #[test]
    fn acquire_grant_slot_does_not_charge_rejected_requests_or_overflow() {
        let grant = test_grant(GrantLimits {
            max_requests: 2,
            max_concurrent: 1,
            max_connections: 4,
            mcp: McpLimits::default(),
        });

        let guard1 = acquire_grant_slot(&grant).expect("first slot succeeds");
        assert_eq!(grant.usage.requests.load(Ordering::SeqCst), 1);

        // Concurrent rejection must not increment `requests`.
        let err = acquire_grant_slot(&grant)
            .err()
            .expect("second concurrent must fail");
        assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(grant.usage.requests.load(Ordering::SeqCst), 1);

        drop(guard1);

        let guard2 = acquire_grant_slot(&grant).expect("second request succeeds");
        assert_eq!(grant.usage.requests.load(Ordering::SeqCst), 2);
        drop(guard2);

        // Over max_requests rejection must not increment `requests` or leak `in_flight`.
        let err = acquire_grant_slot(&grant)
            .err()
            .expect("third request must fail");
        assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(grant.usage.requests.load(Ordering::SeqCst), 2);
        assert_eq!(grant.usage.in_flight.load(Ordering::SeqCst), 0);

        // Overflow boundary: `u64::MAX` must not panic and must reject cleanly.
        let max_grant = test_grant(GrantLimits {
            max_requests: u64::MAX,
            max_concurrent: 2,
            max_connections: 4,
            mcp: McpLimits::default(),
        });
        max_grant.usage.requests.store(u64::MAX, Ordering::SeqCst);
        let err = acquire_grant_slot(&max_grant)
            .err()
            .expect("u64::MAX must reject without overflowing");
        assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(max_grant.usage.requests.load(Ordering::SeqCst), u64::MAX);
        assert_eq!(max_grant.usage.in_flight.load(Ordering::SeqCst), 0);
    }
}
