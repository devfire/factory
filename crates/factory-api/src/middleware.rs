use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use tower::BoxError;
use tracing::info_span;
use uuid::Uuid;

use crate::IpCidr;
use crate::error::{ApiError, ProblemDetails, RequestId, serialize_problem_details};

pub static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
pub static IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");

/// Maximum control-plane JSON request body size (256 KiB).
pub const MAX_JSON_BODY_BYTES: usize = 256 * 1024;

/// Propagates or generates `X-Request-Id`, stores [`RequestId`] in extensions,
/// echoes the header on the response, and stamps `request_id` into any
/// `ProblemDetails` response that did not already set one.
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let incoming = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_valid_request_id(s))
        .map(ToOwned::to_owned);

    let id = incoming.unwrap_or_else(|| Uuid::new_v4().to_string());
    req.extensions_mut().insert(RequestId(id.clone()));

    let mut response = next.run(req).await;
    if let Some(mut problem) = response.extensions_mut().remove::<ProblemDetails>() {
        problem.request_id = Some(id.clone());
        response.headers_mut().remove(header::CONTENT_LENGTH);
        *response.body_mut() = Body::from(serialize_problem_details(&problem));
    }
    if let Ok(header_val) = HeaderValue::from_str(&id) {
        response
            .headers_mut()
            .insert(X_REQUEST_ID.clone(), header_val);
    }
    response
}

/// A client-supplied `X-Request-Id` is only trusted when it is a short,
/// printable token: ASCII alphanumerics plus `-`, `_`, `.`. Anything else
/// (control bytes incl. ESC/CR/LF, spaces, separators) is discarded and
/// replaced with a generated UUID, so it can never inject log/terminal
/// escape sequences into tracing spans or `ProblemDetails`.
pub(crate) fn is_valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Builds a low-cardinality tracing span using the matched route template (`MatchedPath`),
/// never raw URLs or entity IDs.
pub fn make_http_span<B>(req: &axum::http::Request<B>) -> tracing::Span {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map_or("", |r| r.0.as_str());

    info_span!(
        "http_request",
        method = %req.method(),
        route = %route,
        request_id = %request_id,
    )
}

/// Translates `tower` load-shedding and timeout errors into RFC 9457 `ProblemDetails`.
pub async fn handle_tower_error(err: BoxError) -> ApiError {
    if err.is::<tower::timeout::error::Elapsed>() {
        return ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "urn:factory:error:timeout",
            "Gateway Timeout",
            "request exceeded server timeout",
        );
    }
    if err.is::<tower::load_shed::error::Overloaded>() {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:factory:error:overloaded",
            "Service Unavailable",
            "server concurrency limit reached; retry later",
        )
        .with_retry_after(1);
    }
    ApiError::internal("middleware error")
}

/// Hard cap on tracked client IPs per limiter instance. Legitimate login
/// traffic is far below this (each tracked IP gets at most `limit` requests
/// per minute), so a flood of distinct source IPs cannot grow the map beyond
/// it; excess new IPs evict an arbitrary existing entry (its owner simply
/// gets a fresh window) instead of allocating unboundedly.
pub const MAX_TRACKED_IPS: usize = 4096;
/// Full expired-window sweeps run once per this many `allowed` calls
/// (amortized O(N/interval)) rather than on every request.
const CLEANUP_INTERVAL: u64 = 256;

/// Password and login attempts allowed per client address and minute.
pub const LOGIN_ATTEMPTS_PER_MINUTE: u32 = 5;

/// Fixed-window, **per-pod** login throttle: at most `limit` submits per
/// client key per minute. The key is derived from the client IP (see
/// [`client_ip`]: `unknown` when the connection has no peer info, e.g.
/// in-process tests).
/// State is in-memory per process/router (not shared across replicas behind
/// a load balancer), hard-capped at [`MAX_TRACKED_IPS`] entries.
#[derive(Debug, Clone)]
pub struct LoginRateLimiter {
    attempts: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
    limit: u32,
    trusted_proxy_cidrs: Arc<Vec<IpCidr>>,
    calls: Arc<AtomicU64>,
}

impl LoginRateLimiter {
    #[must_use]
    pub fn new(limit: u32, trusted_proxy_cidrs: Vec<IpCidr>) -> Self {
        Self {
            attempts: Arc::new(Mutex::new(HashMap::new())),
            limit: limit.max(1),
            trusted_proxy_cidrs: Arc::new(trusted_proxy_cidrs),
            calls: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The same attempt budget, resolving client addresses behind
    /// `trusted_proxy_cidrs`.
    #[must_use]
    pub fn trusting(mut self, trusted_proxy_cidrs: Vec<IpCidr>) -> Self {
        self.trusted_proxy_cidrs = Arc::new(trusted_proxy_cidrs);
        self
    }

    /// Counts this request against its client's window and reports whether it
    /// is within the limit. The caller renders the refusal in its own shape.
    pub fn admits(&self, req: &Request) -> bool {
        // Key by address only: `SocketAddr::to_string()` includes the ephemeral
        // source port, which would give every connection its own bucket.
        self.allowed(&client_ip(req, &self.trusted_proxy_cidrs))
    }

    fn allowed(&self, key: &str) -> bool {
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

/// Parses one `X-Forwarded-For` entry: a bare IP, or `ip:port` /
/// `[ip6]:port` as some proxies append.
fn parse_forwarded_ip(part: &str) -> Option<IpAddr> {
    part.parse::<IpAddr>().ok().or_else(|| {
        part.parse::<std::net::SocketAddr>()
            .ok()
            .map(|addr| addr.ip())
    })
}

/// Resolves the client's rate-limit key (see [`bucket_key`]). The TCP peer is
/// authoritative:
/// `X-Forwarded-For` is only consulted when the peer is inside a configured
/// trusted-proxy CIDR (otherwise any client could spoof its identity, or —
/// behind a proxy — every client would collapse into the proxy's single
/// bucket and one client could lock out all of them). When trusted, the
/// chain is walked right-to-left past trusted hops and the first untrusted
/// address is the client; if every hop is trusted, the leftmost is.
fn client_ip(req: &Request, trusted_proxy_cidrs: &[IpCidr]) -> String {
    let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
    else {
        return "unknown".to_owned();
    };
    if trusted_proxy_cidrs.is_empty()
        || !trusted_proxy_cidrs.iter().any(|cidr| cidr.contains(&peer))
    {
        return bucket_key(peer);
    }
    let forwarded: Vec<Option<IpAddr>> = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(parse_forwarded_ip)
        .collect();
    for entry in forwarded.iter().rev() {
        match entry {
            Some(ip) if !trusted_proxy_cidrs.iter().any(|cidr| cidr.contains(ip)) => {
                return bucket_key(*ip);
            }
            Some(_) => {}
            // An entry added by the proxy that does not parse must not be
            // skipped for one the client wrote: fall back to the peer.
            None => return bucket_key(peer),
        }
    }
    bucket_key(forwarded.first().copied().flatten().unwrap_or(peer))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use axum::body::Body;
    use axum::extract::{ConnectInfo, Request};

    use super::{LoginRateLimiter, MAX_TRACKED_IPS, client_ip, is_valid_request_id};
    use crate::IpCidr;

    #[test]
    fn request_id_allowlist_rejects_controls_and_separators() {
        assert!(is_valid_request_id("abc-123_X.1"));
        assert!(!is_valid_request_id(""));
        assert!(!is_valid_request_id("bad\x1b[31mred"));
        assert!(!is_valid_request_id("bad\r\nx"));
        assert!(!is_valid_request_id("bad\x00id"));
        assert!(!is_valid_request_id("bad\x7fid"));
        assert!(!is_valid_request_id("has space"));
        assert!(!is_valid_request_id("a/b"));
        assert!(!is_valid_request_id(&"a".repeat(129)));
    }

    #[test]
    fn rate_limiter_keys_by_ip_not_port() {
        // Regression: keying on `SocketAddr::to_string()` (incl. ephemeral
        // port) gave every connection a fresh bucket.
        let limiter = LoginRateLimiter::new(5, Vec::new());
        let admits = |ip: &str, port: u16| {
            let req = Request::builder()
                .extension(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), port)))
                .body(Body::empty())
                .unwrap();
            limiter.admits(&req)
        };
        for port in 40_000..40_005 {
            assert!(admits("203.0.113.7", port), "attempt from port {port}");
        }
        assert!(!admits("203.0.113.7", 40_999));
        assert!(admits("198.51.100.9", 40_000));
    }

    #[test]
    fn login_rate_limiter_evicts_expired_entries() {
        let limiter = LoginRateLimiter::new(5, Vec::new());
        limiter.attempts.lock().unwrap().insert(
            "stale".to_owned(),
            (
                Instant::now()
                    .checked_sub(Duration::from_secs(61))
                    .expect("61s before now is representable"),
                5,
            ),
        );
        assert!(limiter.allowed("fresh"));
        assert!(
            !limiter.attempts.lock().unwrap().contains_key("stale"),
            "expired window must be evicted"
        );
    }

    #[test]
    fn login_rate_limiter_is_hard_capped() {
        let limiter = LoginRateLimiter::new(5, Vec::new());
        for i in 0..MAX_TRACKED_IPS {
            assert!(limiter.allowed(&format!("ip-{i}")));
        }
        assert_eq!(
            limiter.attempts.lock().unwrap().len(),
            MAX_TRACKED_IPS,
            "map must not grow past the cap"
        );
        // A new IP past the cap evicts an existing entry instead of growing.
        assert!(limiter.allowed("overflow"));
        assert_eq!(limiter.attempts.lock().unwrap().len(), MAX_TRACKED_IPS);
    }

    #[test]
    fn client_ip_ignores_forwarded_for_from_untrusted_peer() {
        // Spoofing guard: without a trusted-proxy CIDR the header is never
        // believed, so a client cannot pick its own bucket.
        let req = Request::builder()
            .uri("/ui/login")
            .header("x-forwarded-for", "203.0.113.9")
            .extension(ConnectInfo(SocketAddr::new(
                "198.51.100.1".parse().unwrap(),
                40_000,
            )))
            .body(Body::empty())
            .unwrap();
        assert_eq!(client_ip(&req, &[]), "198.51.100.1");
        let untrusted = [IpCidr::parse("10.0.0.0/8").unwrap()];
        assert_eq!(client_ip(&req, &untrusted), "198.51.100.1");
    }

    #[test]
    fn client_ip_resolves_forwarded_for_behind_trusted_proxy() {
        // Global-lockout regression: two clients behind one trusted proxy
        // must get distinct buckets, not share the proxy's.
        let trusted = [IpCidr::parse("10.0.0.0/8").unwrap()];
        let req = |forwarded: &str| {
            Request::builder()
                .uri("/ui/login")
                .header("x-forwarded-for", forwarded)
                .extension(ConnectInfo(SocketAddr::new(
                    "10.0.0.1".parse().unwrap(),
                    40_000,
                )))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(client_ip(&req("203.0.113.9"), &trusted), "203.0.113.9");
        assert_eq!(client_ip(&req("198.51.100.2"), &trusted), "198.51.100.2");
        // Trusted hops are skipped right-to-left; the first untrusted
        // address from the right is the client.
        assert_eq!(
            client_ip(&req("203.0.113.9, 10.0.0.2"), &trusted),
            "203.0.113.9"
        );
        // All hops trusted: the leftmost address is the client.
        assert_eq!(client_ip(&req("10.0.0.3, 10.0.0.2"), &trusted), "10.0.0.3");
        // Proxies that append a port: the port is stripped, not the entry.
        assert_eq!(
            client_ip(&req("203.0.113.9:51234"), &trusted),
            "203.0.113.9"
        );
        assert_eq!(
            client_ip(&req("203.0.113.9, 10.0.0.2:8443"), &trusted),
            "203.0.113.9"
        );
        assert_eq!(
            client_ip(&req("[2001:db8:1:2::1]:443"), &trusted),
            "2001:db8:1:2::/64"
        );
        // An unparsable entry added by the proxy must not be skipped for
        // one the client wrote: fall back to the peer.
        assert_eq!(
            client_ip(&req("203.0.113.9, not-an-ip"), &trusted),
            "10.0.0.1"
        );
    }

    #[test]
    fn client_ip_buckets_ipv6_by_prefix_and_unmaps_ipv4() {
        let key = |ip: &str| {
            let req = Request::builder()
                .extension(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 40_000)))
                .body(Body::empty())
                .unwrap();
            client_ip(&req, &[])
        };
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:203.0.113.7"), key("203.0.113.7"));
    }
}
