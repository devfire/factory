use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self as axum_mw, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use factory_api::middleware::{
    MAX_JSON_BODY_BYTES, handle_tower_error, make_http_span, request_id_middleware,
};
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::TraceLayer;

use crate::{auth, origin};

pub(crate) static CSP_HEADER: HeaderName = HeaderName::from_static("content-security-policy");
pub(crate) static X_CONTENT_TYPE_OPTIONS: HeaderName =
    HeaderName::from_static("x-content-type-options");
static REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
pub(crate) const STRICT_UI_CSP: &str = "default-src 'none'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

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
/// redirect chain ends at the provider's authorize URL — on a loopback dev
/// instance the form targets are this app's own endpoints, so the wider
/// form-action costs nothing there. Only served when the request's
/// effective host is loopback (see `origin::request_host_is_loopback`), so
/// public deployments keep the strict policy.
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
         font-src https://fonts.gstatic.com; script-src {sources}; connect-src {sources}; \
         form-action {sources} http: https:; frame-ancestors 'none'; base-uri 'none'"
    )
}

pub(crate) fn csp_for_request(headers: &HeaderMap) -> Cow<'static, str> {
    if origin::request_host_is_loopback(headers) {
        let port = origin::effective_authority(headers)
            .and_then(|authority| origin::split_authority(&authority).1.map(str::to_owned));
        Cow::Owned(loopback_csp(port.as_deref()))
    } else {
        Cow::Borrowed(STRICT_UI_CSP)
    }
}

pub(crate) fn with_post_guards<S: Clone + Send + Sync + 'static>(router: Router<S>) -> Router<S> {
    router
        .route_layer(axum_mw::from_fn(auth::reject_cross_origin_post))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
}

pub(crate) fn with_capacity_limits<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    max_concurrency: usize,
    timeout: Option<Duration>,
) -> Router<S> {
    if let Some(timeout) = timeout {
        router.route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(max_concurrency))
                .layer(TimeoutLayer::new(timeout)),
        )
    } else {
        router.route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(max_concurrency)),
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
) -> Router<S> {
    with_observability_layers(router).route_layer(axum_mw::from_fn(security_headers_middleware))
}

pub(crate) fn js_asset<S: Clone + Send + Sync + 'static>(body: &'static str) -> MethodRouter<S> {
    get(move || async move {
        (
            [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
            body,
        )
    })
}

pub(crate) fn css_asset<S: Clone + Send + Sync + 'static>(body: &'static str) -> MethodRouter<S> {
    get(move || async move { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], body) })
}

/// Fixed-window, **per-pod** login throttle: at most 5 submits per peer key per
/// minute, keyed by the peer address (`unknown` when the connection has no peer
/// info, e.g. in-process tests). State is in-memory per process/router (not
/// shared across replicas behind a load balancer) and bounded by window expiry.
#[derive(Clone, Default)]
pub(crate) struct LoginRateLimiter {
    pub(crate) attempts: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl LoginRateLimiter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn allowed(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Evict expired windows so the map stays bounded by active peers
        // rather than every IP ever seen.
        attempts.retain(|_, (started, _)| now.duration_since(*started) < Duration::from_secs(60));
        let entry = attempts.entry(key.to_owned()).or_insert((now, 0));
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= 5
    }
}

pub(crate) async fn login_rate_limit(
    State(limiter): State<LoginRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    // Key by IP only: `SocketAddr::to_string()` includes the ephemeral
    // source port, which would give every connection its own bucket.
    let key = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map_or_else(|| "unknown".to_owned(), |info| info.0.ip().to_string());
    if limiter.allowed(&key) {
        next.run(req).await
    } else {
        (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests").into_response()
    }
}

pub(crate) async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let csp = csp_for_request(req.headers());
    let is_https = auth::request_is_https(req.headers());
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

/// Records low-cardinality RED metrics (`method`, `route` template, `status_class`).
pub(crate) async fn red_metrics_middleware(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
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
    metrics::counter!("factory_http_requests_total", "method" => method.clone(), "route" => route.clone(), "status_class" => status_class).increment(1);
    metrics::histogram!("factory_http_request_duration_seconds", "method" => method, "route" => route).record(start.elapsed().as_secs_f64());
    res
}
