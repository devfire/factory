use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use askama::Template;
use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self as axum_mw, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use factory_api::error::ApiError;
use factory_api::middleware::{
    LoginRateLimiter, MAX_JSON_BODY_BYTES, handle_tower_error, make_http_span,
    request_id_middleware,
};
use tokio::sync::Semaphore;
use tower::ServiceBuilder;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::TraceLayer;

use crate::auth;
use crate::origin::{OriginPolicy, peer_ip};

pub(crate) static CSP_HEADER: HeaderName = HeaderName::from_static("content-security-policy");
pub(crate) static X_CONTENT_TYPE_OPTIONS: HeaderName =
    HeaderName::from_static("x-content-type-options");
static REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
pub(crate) const STRICT_UI_CSP: &str = "default-src 'none'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Loopback-dev variant: `'self'` is one exact origin, but a local server is
/// reached under several loopback aliases (`localhost`, `127.0.0.1`)
/// and previews/proxies may resolve relative actions against a different
/// alias than the page's origin — the browser then blocks e.g. the
/// `OpenRouter` connect form (`form-action 'self'` vs an absolute
/// `http://127.0.0.1:8888/...` destination). Explicitly allow every loopback
/// alias for `script-src`/`connect-src`, with the request's exact port
/// spelled out (some engines ignore `:*` wildcard-port sources).
/// `form-action` additionally allows `http:`/`https:` scheme sources:
/// engines disagree on IP-literal host-source matching, and the form
/// navigation page hands off to the provider — on a loopback dev
/// instance the form targets are this app's own endpoints, so the wider
/// form-action costs nothing there. Only served when the request's
/// effective host is loopback (see `OriginPolicy::request_host_is_loopback`),
/// so public deployments keep the strict policy.
pub(crate) fn loopback_csp(port: Option<&str>) -> String {
    let suffix = port.map_or(String::new(), |p| format!(":{p}"));
    // No `[::1]` source: the CSP host-source grammar has no IPv6-literal
    // syntax, so engines reject it as an invalid source (console noise).
    // `[::1]` pages are covered by `'self'` for same-origin subresources.
    let mut sources = String::from("'self'");
    for scheme in ["http", "https"] {
        for host in ["127.0.0.1", "localhost"] {
            sources.push(' ');
            sources.push_str(scheme);
            sources.push_str("://");
            sources.push_str(host);
            sources.push_str(&suffix);
        }
    }
    format!(
        "default-src 'none'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
         font-src https://fonts.gstatic.com; img-src 'self'; script-src {sources}; connect-src {sources}; \
         form-action {sources} http: https:; frame-ancestors 'none'; base-uri 'none'"
    )
}

pub(crate) fn csp_for_request(
    policy: &OriginPolicy,
    headers: &HeaderMap,
    peer: Option<std::net::IpAddr>,
) -> Cow<'static, str> {
    if policy.request_host_is_loopback(headers, peer) {
        let port = policy
            .effective_authority(headers, peer)
            .and_then(|authority| {
                crate::origin::split_authority(&authority)
                    .1
                    .map(str::to_owned)
            });
        Cow::Owned(loopback_csp(port.as_deref()))
    } else {
        Cow::Borrowed(STRICT_UI_CSP)
    }
}

pub(crate) fn with_post_guards<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    policy: OriginPolicy,
) -> Router<S> {
    router
        .route_layer(axum_mw::from_fn_with_state(
            policy,
            auth::reject_cross_origin_post,
        ))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
        .route_layer(axum_mw::map_response(problem_payload_too_large))
}

/// Gives the body-limit layer's plain-text `413` the problem details `/v1`
/// answers with.
async fn problem_payload_too_large(res: Response) -> Response {
    if res.status() != StatusCode::PAYLOAD_TOO_LARGE {
        return res;
    }
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "urn:factory:error:payload-too-large",
        "Payload Too Large",
        "request body exceeds maximum allowed size",
    )
    .into_response()
}

/// The `/v1` error body media type, renamed copy (the constant is
/// `pub(crate)` in `factory-api`).
const PROBLEM_JSON: &str = "application/problem+json";

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate {
    heading: String,
    detail: String,
    back_href: Option<String>,
}

/// The shared page a browser sees when something went wrong: an
/// `ApiError` rendered as HTML, or a connect flow refused by its
/// provider. Askama escapes the fields, so a stored error string can
/// never break out of the page.
pub(crate) fn render_error_page(
    status: StatusCode,
    heading: String,
    detail: String,
    back_href: Option<String>,
) -> Response {
    let template = ErrorTemplate {
        heading,
        detail,
        back_href,
    };
    match template.render() {
        Ok(body) => (status, Html(body)).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to render error page");
            (StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong.").into_response()
        }
    }
}

/// Renders `application/problem+json` errors as HTML for navigations
/// that accept `text/html`: a form POST that fails must land back in
/// the UI, not on a JSON document. Non-browser callers (CLI, API),
/// whose `Accept` never promises HTML, still get the problem document.
pub(crate) async fn html_error_pages(req: Request, next: Next) -> Response {
    let accepts_html = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("text/html"));
    let res = next.run(req).await;
    if !accepts_html {
        return res;
    }
    let is_problem = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(PROBLEM_JSON));
    if !is_problem {
        return res;
    }
    let status = res.status();
    let Ok(bytes) = axum::body::to_bytes(res.into_body(), MAX_JSON_BODY_BYTES).await else {
        return (status, "Request failed.").into_response();
    };
    let Ok(problem) = serde_json::from_slice::<factory_api::error::ProblemDetails>(&bytes) else {
        return (status, "Request failed.").into_response();
    };
    render_error_page(
        status,
        problem.title,
        problem.detail,
        Some("/ui".to_owned()),
    )
}

/// Body limit for skill form/import POST routes. A valid skill is up to
/// 128 KiB decoded, but submitted as `application/x-www-form-urlencoded`
/// the same Markdown expands 3x–9x (newlines, punctuation and UTF-8 are
/// percent-encoded), so the default 256 KiB guard would reject valid
/// 90–128 KiB skills with 413. 1 MiB covers the worst-case expansion plus
/// the other form fields; the decoded 128 KiB cap is still enforced by
/// `parse_skill_markdown` in the handler.
pub(crate) const MAX_SKILL_FORM_BODY_BYTES: usize = 1024 * 1024;

pub(crate) fn with_skill_post_guards<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    policy: OriginPolicy,
) -> Router<S> {
    router
        .route_layer(axum_mw::from_fn_with_state(
            policy,
            auth::reject_cross_origin_post,
        ))
        .route_layer(RequestBodyLimitLayer::new(MAX_SKILL_FORM_BODY_BYTES))
        .route_layer(axum_mw::map_response(problem_payload_too_large))
}

pub(crate) fn with_capacity_limits<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    semaphore: Arc<Semaphore>,
    timeout: Option<Duration>,
) -> Router<S> {
    let limit = GlobalConcurrencyLimitLayer::with_semaphore(semaphore);
    if let Some(timeout) = timeout {
        router.route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(limit)
                .layer(TimeoutLayer::new(timeout)),
        )
    } else {
        router.route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(limit),
        )
    }
}

pub(crate) fn with_observability_layers<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
) -> Router<S> {
    router
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
        .route_layer(axum_mw::from_fn(request_id_middleware))
}

pub(crate) fn with_observability_and_security<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    policy: OriginPolicy,
) -> Router<S> {
    with_observability_layers(router).route_layer(axum_mw::from_fn_with_state(
        policy,
        security_headers_middleware,
    ))
}

pub(crate) fn js_asset<S: Clone + Send + Sync + 'static>(body: &'static str) -> MethodRouter<S> {
    get(move || async move {
        (
            [
                (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                // Editor/dashboard JS changes often; stale cached scripts
                // resurrect old draft keys and logic.
                (header::CACHE_CONTROL, "no-cache"),
            ],
            body,
        )
    })
}

pub(crate) fn css_asset<S: Clone + Send + Sync + 'static>(body: &'static str) -> MethodRouter<S> {
    get(move || async move {
        (
            [
                (header::CONTENT_TYPE, "text/css; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            body,
        )
    })
}

pub(crate) fn svg_asset<S: Clone + Send + Sync + 'static>(body: &'static str) -> MethodRouter<S> {
    get(move || async move {
        (
            [
                (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
                (
                    CSP_HEADER.clone(),
                    "default-src 'none'; frame-ancestors 'none'",
                ),
            ],
            body,
        )
    })
}

/// Plain-text `429` flavor of the shared [`LoginRateLimiter`] for browser routes.
pub(crate) async fn login_rate_limit(
    State(limiter): State<LoginRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    if limiter.admits(&req) {
        next.run(req).await
    } else {
        (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests").into_response()
    }
}

pub(crate) async fn security_headers_middleware(
    State(policy): State<OriginPolicy>,
    req: Request,
    next: Next,
) -> Response {
    let peer = peer_ip(&req);
    let csp = csp_for_request(&policy, req.headers(), peer);
    let is_https = policy.request_is_https(req.headers(), peer);
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    // `csp` interpolates only a numeric port into fixed literals, so it is
    // always a valid header value; fall back to the strict policy if not.
    // `or_insert` preserves stricter handler-set policies (e.g. downloads
    // serving `default-src 'none'; sandbox` / `private, no-store`, static
    // assets serving `no-cache`) instead of overwriting them.
    let csp_value = HeaderValue::try_from(csp.as_ref())
        .unwrap_or_else(|_| HeaderValue::from_static(STRICT_UI_CSP));
    headers.entry(CSP_HEADER.clone()).or_insert(csp_value);
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    headers
        .entry(X_CONTENT_TYPE_OPTIONS.clone())
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(REFERRER_POLICY.clone())
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    if is_https {
        headers
            .entry(header::STRICT_TRANSPORT_SECURITY)
            .or_insert_with(|| HeaderValue::from_static("max-age=31536000; includeSubDomains"));
    }
    res
}

/// Maps an HTTP method to a closed label set for Prometheus. The raw method
/// token is attacker-controlled (HTTP/1.1 allows arbitrary method tokens),
/// so recording it verbatim would let a client mint unbounded metric series
/// and exhaust memory; anything outside the standard set collapses to
/// `"OTHER"`.
pub(crate) fn metric_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

/// Records low-cardinality RED metrics (`method`, `route` template, `status_class`).
pub(crate) async fn red_metrics_middleware(req: Request, next: Next) -> Response {
    let method = metric_method(req.method());
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let start = Instant::now();
    let res = next.run(req).await;
    let status_class = match res.status().as_u16() {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    };
    metrics::counter!("factory_http_requests_total", "method" => method, "route" => route.clone(), "status_class" => status_class).increment(1);
    metrics::histogram!("factory_http_request_duration_seconds", "method" => method, "route" => route).record(start.elapsed().as_secs_f64());
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UiRoute as _;
    use tower::ServiceExt;

    fn refused_router() -> Router {
        Router::new()
            .ui_route(
                "/ui/fail",
                axum::routing::get(|| async { ApiError::forbidden("Tenant admin role required.") }),
            )
            .layer(axum_mw::from_fn(html_error_pages))
    }

    #[tokio::test]
    async fn problem_documents_become_html_only_for_html_navigations() {
        for (accept, expected) in [
            (Some("text/html,application/xhtml+xml"), "text/html"),
            (None, "application/problem+json"),
            (Some("application/json"), "application/problem+json"),
        ] {
            let mut builder = axum::http::Request::get("/ui/fail");
            if let Some(accept) = accept {
                builder = builder.header(header::ACCEPT, accept);
            }
            let res = refused_router()
                .oneshot(builder.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            let content_type = res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.split(';').next().unwrap_or_default().to_owned());
            if expected == "text/html" {
                let bytes = axum::body::to_bytes(res.into_body(), 256 * 1024)
                    .await
                    .unwrap();
                let body = String::from_utf8_lossy(&bytes);
                assert!(
                    body.contains("Tenant admin role required."),
                    "html error page must carry the detail: {body}"
                );
            }
            assert_eq!(
                content_type.as_deref(),
                Some(expected),
                "accept: {accept:?}"
            );
        }
    }
}
