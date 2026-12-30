use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use std::sync::Arc;

use super::ProxyState;
use super::billing::{RequestEstimate, enforce_billing_policy, request_stream_usage};
use super::egress::handle_connect;
use super::grant::{ConnectionPermitSlot, Grant, grant_for};
use super::hosted;
use super::pricing::PricingTable;
use super::provider::Provider;
use super::response::{charge_unreported, estimate_charge_micros, pump_body};
use super::send::send_traced;
use super::trace::{Charged, LlmRecord, record_refusal};
use super::upstream::{build_upstream_target, connection_header_names, is_hop_by_hop_header};
use super::usage::{EstimateChargeGuard, InFlightGuard, try_increment_below};
use factory_core::trace::SpanStatus;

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

/// Reads the request body under a 30s slowloris timeout and parses it as
/// JSON when possible.
async fn read_body(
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
        return Err(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    };
    let body_json: Option<serde_json::Value> = if body_bytes.is_empty() {
        None
    } else {
        // Bounded parse (issue #312): an over-budget body is treated
        // like malformed JSON, so it is never materialized as a DOM.
        crate::bounded_json::parse_bounded_json(&body_bytes, crate::bounded_json::MAX_JSON_NODES)
            .ok()
    };
    Ok((body_bytes, body_json))
}

/// Body to send upstream, with the estimate to bill if its response does not
/// report usage. The body is exactly what was validated, plus the usage
/// opt-in: re-serializing the parsed body collapses duplicate JSON keys
/// (last-key-wins in the parser) so a first-key-wins upstream cannot see
/// a different `model` than the allowlist checked. Non-JSON bodies are
/// forwarded raw (and are rejected by `enforce_model_allowlist` on
/// allowlisted POST routes).
fn prepare_upstream_body(
    provider: Provider,
    method: &Method,
    rest: &str,
    raw: axum::body::Bytes,
    mut body_json: Option<serde_json::Value>,
) -> Result<(axum::body::Bytes, Option<RequestEstimate>), Response<Body>> {
    let body = match &mut body_json {
        Some(json) => {
            request_stream_usage(rest, json);
            serde_json::to_vec(json)
                .map(axum::body::Bytes::from)
                .map_err(|_| {
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to serialize validated request body",
                    )
                })?
        }
        None => raw,
    };
    let estimate = RequestEstimate::for_request(provider, method, rest, &body, body_json.as_ref());
    Ok((body, estimate))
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
    let refuse = |model, response| traced_refusal(&grant, provider, &parts.method, model, response);
    if !grant.providers.contains(&provider) {
        return refuse(
            None,
            error_response(StatusCode::FORBIDDEN, "provider not allowed for this task"),
        );
    }
    // Per-grant materialized credential (issue #52 Phase 2): the config
    // lives on the grant, never in worker-global proxy state.
    let Some(config) = grant.provider_configs.get(&provider) else {
        return error_response(StatusCode::NOT_FOUND, "provider not configured");
    };

    let in_flight = match acquire_grant_slot(&grant) {
        Ok(guard) => guard,
        Err(err_resp) => return refuse(None, err_resp),
    };

    let (raw_body, body_json) = match read_body(body).await {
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
        return refuse(request_model, err_resp);
    }

    if parts.method == Method::POST
        && let Err(err_resp) = enforce_billing_policy(provider, body_json.as_ref(), &grant)
    {
        return refuse(request_model, err_resp);
    }

    let inspected = parts.method == Method::POST && !state.hosted_tools.contains(&provider);
    if inspected && let Err(err_resp) = hosted::enforce(provider, body_json.as_ref(), &grant) {
        return refuse(request_model, err_resp);
    }

    let (body_bytes, estimate) =
        match prepare_upstream_body(provider, &parts.method, &rest, raw_body, body_json) {
            Ok(prepared) => prepared,
            Err(err_resp) => return err_resp,
        };

    let (url, upstream_headers) =
        match build_upstream_target(provider, config, &parts, &rest, &body_bytes) {
            Ok(target) => target,
            Err(err_resp) => return err_resp,
        };

    let Ok(method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported method");
    };
    let request = state
        .client
        .request(method, url)
        .headers(upstream_headers)
        .body(body_bytes);
    let model = request_model.as_deref();
    let (upstream, estimate_guard, record) =
        match send_traced(&state.pricing, &grant, provider, model, estimate, request).await {
            Ok(sent) => sent,
            Err(err_resp) => return err_resp,
        };

    build_upstream_response(
        upstream,
        &grant,
        Arc::clone(&state.pricing),
        provider,
        request_model,
        estimate,
        estimate_guard,
        in_flight,
        record,
    )
}

/// Records a refused model call; other methods are not model calls.
fn traced_refusal(
    grant: &Grant,
    provider: Provider,
    method: &Method,
    model: Option<String>,
    response: Response<Body>,
) -> Response<Body> {
    if *method == Method::POST {
        record_refusal(
            &grant.usage,
            provider,
            model,
            response.status().as_u16(),
            "refused by the credential proxy",
        );
    }
    response
}

/// Fail closed on a non-identity Content-Encoding (including non-UTF-8
/// header values) despite requesting identity: relaying compressed bytes
/// would corrupt the sandbox stream and silently record $0 (reqwest here
/// cannot decompress).
pub(super) fn has_non_identity_content_encoding(headers: &HeaderMap) -> bool {
    headers
        .get_all(axum::http::header::CONTENT_ENCODING)
        .iter()
        .any(|value| {
            value.to_str().map_or(true, |raw| {
                !raw.split(',').all(|enc| {
                    let enc = enc.trim();
                    enc.is_empty() || enc.eq_ignore_ascii_case("identity")
                })
            })
        })
}

// Each argument is a distinct input of the one response.
#[allow(clippy::too_many_arguments)]
fn build_upstream_response(
    upstream: reqwest::Response,
    grant: &Grant,
    pricing: Arc<PricingTable>,
    provider: Provider,
    request_model: Option<String>,
    estimate: Option<RequestEstimate>,
    mut estimate_guard: Option<EstimateChargeGuard>,
    in_flight: InFlightGuard,
    mut record: Option<LlmRecord>,
) -> Response<Body> {
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if let Some(record) = record.as_mut() {
        record.http_status = Some(status.as_u16());
    }
    // Providers bill successful generations only. An error status
    // certainly was not billed, so refund the pre-charged estimate.
    if !status.is_success()
        && let Some(guard) = estimate_guard.as_mut()
    {
        guard.refund();
    }
    let estimate = estimate.filter(|_| status.is_success());
    let non_identity_encoding = has_non_identity_content_encoding(upstream.headers());
    if non_identity_encoding {
        // Refund first: the charge below is the same estimate, so the
        // two must not stack.
        if let Some(guard) = estimate_guard.as_mut() {
            guard.refund();
        }
        grant.usage.settle(|| {
            let mut charged = Charged::default();
            if let Some(estimate) = estimate {
                let model = request_model.as_deref();
                charge_unreported(&pricing, &grant.usage, provider, model, estimate, 0);
                charged = Charged {
                    tokens: estimate.unreported_usage(0).into(),
                    micros: estimate_charge_micros(&pricing, provider, model, estimate, 0),
                    estimated: true,
                };
            }
            record.take().map(|record| {
                record.into_span(
                    SpanStatus::Error,
                    Some("upstream returned an unsupported content encoding"),
                    charged,
                )
            })
        });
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
    builder
        .body(pump_body(
            upstream,
            Arc::clone(&grant.usage),
            pricing,
            provider,
            request_model,
            estimate,
            estimate_guard,
            in_flight,
            record,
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
    // cost charged for finished responses so far. `>=` (not
    // `>`): a request arriving exactly at budget is refused, and a zero
    // budget is *no* budget (fail closed), never unlimited.
    if grant.usage.settled_cost_usd() >= grant.budget_usd {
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
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    fn test_grant(limits: GrantLimits) -> Grant {
        Grant {
            providers: vec![Provider::OpenAi],
            provider_configs: HashMap::new(),
            allowed_model: None,
            budget_usd: CostUsd::try_from_micros(1_000_000).unwrap(),
            egress_hosts: Vec::new(),
            mcp_servers: HashMap::new(),
            sse_endpoints: super::super::mcp_sse::SseEndpoints::default(),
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
