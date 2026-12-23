use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self as axum_mw, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use factory_api::IpCidr;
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

use crate::auth;
use crate::origin::{OriginPolicy, peer_ip};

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
         font-src https://fonts.gstatic.com; script-src {sources}; connect-src {sources}; \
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

/// Hard cap on tracked client IPs per limiter instance. Legitimate login
/// traffic is far below this (each tracked IP gets at most `limit` requests
/// per minute), so a flood of distinct source IPs cannot grow the map beyond
/// it; excess new IPs evict an arbitrary existing entry (its owner simply
/// gets a fresh window) instead of allocating unboundedly.
pub(crate) const MAX_TRACKED_IPS: usize = 4096;
/// Full expired-window sweeps run once per this many `allowed` calls
/// (amortized O(N/interval)) rather than on every request.
const CLEANUP_INTERVAL: u64 = 256;

/// Fixed-window, **per-pod** login throttle: at most `limit` submits per
/// client key per minute. The key is derived from the client IP (see
/// [`client_ip`]: `unknown` when the connection has no peer info, e.g.
/// in-process tests).
/// State is in-memory per process/router (not shared across replicas behind
/// a load balancer), hard-capped at [`MAX_TRACKED_IPS`] entries.
#[derive(Clone)]
pub(crate) struct LoginRateLimiter {
    pub(crate) attempts: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
    limit: u32,
    trusted_proxy_cidrs: Arc<Vec<IpCidr>>,
    calls: Arc<AtomicU64>,
}

impl LoginRateLimiter {
    pub(crate) fn new(limit: u32, trusted_proxy_cidrs: Vec<IpCidr>) -> Self {
        Self {
            attempts: Arc::new(Mutex::new(HashMap::new())),
            limit: limit.max(1),
            trusted_proxy_cidrs: Arc::new(trusted_proxy_cidrs),
            calls: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn allowed(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Amortized sweep of expired windows; the hard cap below — not this
        // sweep — is what bounds the map, so a flood cannot force an O(N)
        // scan on every request.
        if self
            .calls
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(CLEANUP_INTERVAL)
        {
            attempts
                .retain(|_, (started, _)| now.duration_since(*started) < Duration::from_secs(60));
        }
        if !attempts.contains_key(key) && attempts.len() >= MAX_TRACKED_IPS {
            // Evict one arbitrary entry so a new IP is still tracked without
            // growing the map; `keys().next()` is O(1).
            if let Some(evict) = attempts.keys().next().cloned() {
                attempts.remove(&evict);
            }
        }
        let entry = attempts.entry(key.to_owned()).or_insert((now, 0));
        // A stale window for this key restarts instead of counting forever.
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.limit
    }
}

/// Maps a client address to its rate-limit bucket. One IPv6 client commonly
/// controls a whole /64 and can rotate through it, so IPv6 is keyed by that
/// prefix. IPv4-mapped addresses are keyed as their IPv4 form, both so they
/// share the native bucket and so they do not all collapse into `::/64`.
fn bucket_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let prefix = Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64));
            format!("{prefix}/64")
        }
    }
}

/// Resolves the client's rate-limit key (see [`bucket_key`]). The TCP peer is
/// authoritative:
/// `X-Forwarded-For` is only consulted when the peer is inside a configured
/// trusted-proxy CIDR (otherwise any client could spoof its identity, or —
/// behind a proxy — every client would collapse into the proxy's single
/// bucket and one client could lock out all of them). When trusted, the
/// chain is walked right-to-left past trusted hops and the first untrusted
/// address is the client; if every hop is trusted, the leftmost is.
pub(crate) fn client_ip(req: &Request, trusted_proxy_cidrs: &[IpCidr]) -> String {
    let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip())
    else {
        return "unknown".to_owned();
    };
    if trusted_proxy_cidrs.is_empty()
        || !trusted_proxy_cidrs.iter().any(|cidr| cidr.contains(&peer))
    {
        return bucket_key(peer);
    }
    let forwarded: Vec<IpAddr> = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect();
    for ip in forwarded.iter().rev() {
        if !trusted_proxy_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return bucket_key(*ip);
        }
    }
    bucket_key(forwarded.first().copied().unwrap_or(peer))
}

pub(crate) async fn login_rate_limit(
    State(limiter): State<LoginRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    // Key by address only: `SocketAddr::to_string()` includes the ephemeral
    // source port, which would give every connection its own bucket.
    let key = client_ip(&req, &limiter.trusted_proxy_cidrs);
    if limiter.allowed(&key) {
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
