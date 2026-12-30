//! Same-origin enforcement for state-changing requests: forwarded-header
//! aware authority comparison plus the `reject_cross_origin_post` middleware.

use crate::error::ApiError;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use url::Url;

use crate::IpCidr;

/// How the effective authority/scheme of a request is derived.
///
/// Forwarding headers (`X-Forwarded-Host`, `X-Forwarded-Port`,
/// `X-Forwarded-Proto`, RFC 7239 `Forwarded`) are client-controllable, so
/// they are honored only when the TCP peer is inside a configured trusted
/// proxy CIDR (the same list that gates `X-Forwarded-For`). When a
/// `public_base_url` is configured it is the sole source of authority and
/// scheme and forwarding headers are ignored entirely. Otherwise `Host`
/// is authoritative and the scheme is plain `http` (TLS is only ever
/// terminated by the trusted proxy, which reports it via the headers).
#[derive(Clone, Debug)]
pub struct OriginPolicy {
    trusted_proxy_cidrs: Arc<Vec<IpCidr>>,
    public_base_url: Option<Url>,
}

impl OriginPolicy {
    #[must_use]
    pub fn new(trusted_proxy_cidrs: Vec<IpCidr>, public_base_url: Option<Url>) -> Self {
        Self {
            trusted_proxy_cidrs: Arc::new(trusted_proxy_cidrs),
            public_base_url,
        }
    }

    /// Whether `peer` is a configured trusted proxy. A missing peer (no
    /// `ConnectInfo`, e.g. in-process tests) is never trusted.
    fn trusts(&self, peer: Option<IpAddr>) -> bool {
        peer.is_some_and(|ip| {
            self.trusted_proxy_cidrs
                .iter()
                .any(|cidr| cidr.contains(&ip))
        })
    }

    /// The request scheme: the configured public origin's scheme, else the
    /// trusted proxy's forwarded proto, else `http`.
    #[must_use]
    pub fn request_scheme(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> &'static str {
        if let Some(base) = &self.public_base_url {
            return if base.scheme() == "https" {
                "https"
            } else {
                "http"
            };
        }
        if self.trusts(peer) {
            if let Some(proto) = first_header_value(headers, "x-forwarded-proto") {
                return if proto.eq_ignore_ascii_case("https") {
                    "https"
                } else {
                    "http"
                };
            }
            if let Some(proto) = forwarded_param(headers, "proto") {
                return if proto.eq_ignore_ascii_case("https") {
                    "https"
                } else {
                    "http"
                };
            }
        }
        "http"
    }

    #[must_use]
    pub fn request_is_https(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
        self.request_scheme(headers, peer) == "https"
    }

    /// Public authority the browser addressed: the configured public
    /// origin's authority, else (from a trusted proxy) the forwarded host
    /// with `X-Forwarded-Port` re-attached, else the RFC 7239 `Forwarded`
    /// host, else the request `Host`.
    #[must_use]
    pub fn effective_authority(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<String> {
        if let Some(base) = &self.public_base_url {
            let host = base.host_str()?;
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            return Some(match base.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            });
        }
        self.forwarded_or_host_authority(headers, peer)
    }

    /// Authority the browser actually addressed, ignoring any configured
    /// `public_base_url` anchor: (from a trusted proxy) the forwarded host
    /// with `X-Forwarded-Port` re-attached, else the RFC 7239 `Forwarded`
    /// host, else the request `Host`.
    fn forwarded_or_host_authority(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Option<String> {
        if self.trusts(peer) {
            if let Some(forwarded_host) = first_header_value(headers, "x-forwarded-host") {
                let (_, port) = split_authority(forwarded_host);
                return Some(match port {
                    Some(_) => forwarded_host.to_owned(),
                    None => match first_header_value(headers, "x-forwarded-port") {
                        Some(port) if is_numeric_port(port) => {
                            format!("{forwarded_host}:{port}")
                        }
                        _ => forwarded_host.to_owned(),
                    },
                });
            }
            if let Some(host) = forwarded_param(headers, "host") {
                return Some(host.to_owned());
            }
        }
        headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|host| !host.is_empty())
            .map(str::to_owned)
    }

    /// Authority for dynamically generated provider callback URLs
    /// (`/auth/llm/{kind}/callback`, `/auth/mcp/callback`): normally the
    /// [`Self::effective_authority`], but when the browser addressed the
    /// app under a different loopback alias than the effective authority
    /// (`localhost:8888` vs an anchored `127.0.0.1:8888`, same port), the
    /// browser's own authority wins. Cookies are host-only, so a callback
    /// pinned to the other alias arrives without the state (and session)
    /// cookie and fails with "Missing state cookie." — these providers
    /// accept any loopback callback, so there is no registered-host reason
    /// to pin the alias (unlike the GitHub sign-in callback). Non-loopback
    /// mismatches keep the anchored/trusted effective authority.
    #[must_use]
    pub fn callback_authority(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<String> {
        let effective = self.effective_authority(headers, peer)?;
        let Some(browser) = self.forwarded_or_host_authority(headers, peer) else {
            return Some(effective);
        };
        let (browser_host, browser_port) = split_authority(&browser);
        let (effective_host, effective_port) = split_authority(&effective);
        if browser_port == effective_port
            && authority_host_is_loopback(&browser_host)
            && authority_host_is_loopback(&effective_host)
        {
            Some(browser)
        } else {
            Some(effective)
        }
    }

    /// `scheme://authority/` to build a provider callback on, for a flow the
    /// browser itself started. `None` when the request's authority would
    /// smuggle anything beyond a host and port into the URL.
    #[must_use]
    pub fn callback_origin(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<Url> {
        let scheme = self.request_scheme(headers, peer);
        let authority = self.callback_authority(headers, peer);
        bare_origin(&format!(
            "{scheme}://{}/",
            authority.as_deref().unwrap_or("127.0.0.1")
        ))
    }

    /// [`Self::callback_origin`] for a flow started by an API client but
    /// finished in a browser: a `localhost` alias becomes `127.0.0.1`, where
    /// sign-in puts the session cookie the callback needs.
    #[must_use]
    pub fn api_callback_origin(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<Url> {
        match self.canonical_loopback_location(headers, peer, "/") {
            Some(canonical) => bare_origin(&canonical),
            None => self.callback_origin(headers, peer),
        }
    }

    /// True when the effective authority names a loopback host: `localhost`
    /// (or a `*.localhost` subdomain, which browsers resolve to loopback),
    /// or a loopback IP literal (`127.0.0.0/8`, `::1`). Used to widen the
    /// CSP `'self'` sources on local dev deployments, where the same server
    /// is reachable under several loopback aliases that are distinct
    /// origins to a browser (`localhost:8888` vs `127.0.0.1:8888`).
    #[must_use]
    pub fn request_host_is_loopback(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
        let Some(authority) = self.effective_authority(headers, peer) else {
            return false;
        };
        let (host, _port) = split_authority(&authority);
        authority_host_is_loopback(&host)
    }

    /// Rejects cross-origin state-changing requests. If `Origin` (preferred)
    /// or `Referer` is present, its scheme and authority must equal the
    /// request's effective scheme and authority — this blocks cross-site
    /// and same-site-sibling-subdomain form posts. A present-but-non-UTF-8
    /// `Origin`/`Referer` fails closed. Requests with neither header
    /// (non-browser clients) fall through to the token check.
    ///
    /// The serialized opaque origin `Origin: null` carries no authority to
    /// compare, so — like an absent header — it falls through to the CSRF
    /// token checks; every state-changing handler verifies a synchronizer
    /// token, and any cross-site form post would still need that token.
    /// Local sign-in has no session to bind a token to, so it additionally
    /// refuses opaque origins (see [`is_opaque_origin`]).
    #[must_use]
    pub fn same_origin(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
        let Some(source) = headers
            .get(header::ORIGIN)
            .or_else(|| headers.get(header::REFERER))
        else {
            return true;
        };
        // Present but not valid UTF-8: fail closed rather than skipping
        // the check entirely.
        let Ok(source) = source.to_str() else {
            return false;
        };
        if source.trim().eq_ignore_ascii_case("null") {
            return true;
        }
        let Some((scheme, rest)) = source.split_once("://") else {
            return false;
        };
        let scheme = scheme.to_ascii_lowercase();
        // The origin's scheme must match the request's (effective) scheme:
        // an `http://` origin must not match an HTTPS host.
        if scheme != self.request_scheme(headers, peer) {
            return false;
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return false;
        }
        let Some(effective) = self.effective_authority(headers, peer) else {
            return false;
        };
        normalize_authority(authority, &scheme) == normalize_authority(&effective, &scheme)
    }

    #[must_use]
    pub fn canonical_loopback_location(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        path_and_query: &str,
    ) -> Option<String> {
        // Decide from the authority the browser actually addressed, not
        // the configured anchor: with `FACTORY_PUBLIC_BASE_URL` set to
        // `http://127.0.0.1:8888` (Compose default) the effective authority
        // is already the IP literal, so checking it never redirects a
        // browser that arrived on `localhost:8888` — and its form post is
        // then rejected as cross-origin against the anchor.
        let browser = self.forwarded_or_host_authority(headers, peer)?;
        let (host, port) = split_authority(&browser);
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&host)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if bare != "localhost" && !bare.ends_with(".localhost") {
            return None;
        }
        let scheme = self.request_scheme(headers, peer);
        if self.public_base_url.is_some() {
            // Anchored: redirect only to a different loopback anchor on the
            // same port. A public anchor must not bounce the browser to
            // 127.0.0.1, and an anchor that already matches the browser
            // authority must not redirect to itself.
            let effective = self.effective_authority(headers, peer)?;
            let (effective_host, effective_port) = split_authority(&effective);
            if port != effective_port
                || !authority_host_is_loopback(&effective_host)
                || normalize_authority(&browser, scheme) == normalize_authority(&effective, scheme)
            {
                return None;
            }
            return Some(format!("{scheme}://{effective}{path_and_query}"));
        }
        let port = port.map_or(String::new(), |p| format!(":{p}"));
        Some(format!("{scheme}://127.0.0.1{port}{path_and_query}"))
    }
}

/// TCP peer of the request, when the server was built with connect info.
pub fn peer_ip(req: &Request) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
}

/// Optional `ConnectInfo` extractor: `Option<ConnectInfo<_>>` is not itself
/// an extractor (its rejection is not infallible), so handlers that need the
/// TCP peer take this instead. Missing connect info (in-process tests)
/// yields `None`, which [`OriginPolicy`] always treats as untrusted.
#[derive(Clone, Copy)]
pub struct MaybeConnectInfo(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for MaybeConnectInfo
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // The trait signature requires an async fn (RPITIT future); this
        // extractor itself has nothing to await.
        async move {
            Ok(Self(
                parts
                    .extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|info| info.0),
            ))
        }
        .await
    }
}

/// TCP peer carried by a [`MaybeConnectInfo`] extractor.
#[must_use]
pub fn connect_peer(peer: MaybeConnectInfo) -> Option<IpAddr> {
    peer.0.map(|addr| addr.ip())
}

/// True for the serialized opaque origin `Origin: null`, which a sandboxed
/// frame sends whatever site embeds it.
pub fn is_opaque_origin(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin.as_bytes().trim_ascii().eq_ignore_ascii_case(b"null"))
}

fn bare_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

/// First comma-separated value of a forwarding header, trimmed.
fn first_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The value of the `param=` parameter of the first RFC 7239 `Forwarded`
/// element, if any.
fn forwarded_param<'a>(headers: &'a HeaderMap, param: &str) -> Option<&'a str> {
    let first = headers
        .get("forwarded")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())?;
    first.split(';').find_map(|pair| {
        let (name, value) = pair.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case(param) {
            return None;
        }
        let value = value.trim().trim_matches('"');
        (!value.is_empty()).then_some(value)
    })
}

/// Splits `authority` into host (userinfo stripped, IPv6 brackets kept) and
/// numeric port, when present.
#[must_use]
pub fn split_authority(authority: &str) -> (String, Option<&str>) {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(v6) = authority.strip_prefix('[') {
        return match v6.split_once(']') {
            Some((host, tail)) => (
                format!("[{host}]"),
                tail.strip_prefix(':').filter(|p| is_numeric_port(p)),
            ),
            None => (authority.to_owned(), None),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if is_numeric_port(port) => (host.to_owned(), Some(port)),
        _ => (authority.to_owned(), None),
    }
}

fn is_numeric_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

/// True when a bare host (no port, IPv6 brackets kept) is a loopback alias:
/// `localhost` (or a `*.localhost` subdomain, which browsers resolve to
/// loopback) or a loopback IP literal (`127.0.0.0/8`, `::1`).
fn authority_host_is_loopback(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Lowercases `authority`, strips userinfo/trailing dot, and drops `port`
/// when it is `scheme`'s default, so `Example.COM:443` and `example.com`
/// compare equal under `https`.
fn normalize_authority(authority: &str, scheme: &str) -> String {
    let (host, port) = split_authority(authority);
    let host = host.trim_end_matches('.').to_lowercase();
    let is_default_port = matches!(
        (scheme, port),
        ("http", Some("80")) | ("https", Some("443"))
    );
    match port {
        Some(port) if !is_default_port => format!("{host}:{port}"),
        _ => host,
    }
}

/// Browser entry points of the sign-in/device journey, canonicalized by
/// [`canonical_loopback_redirect`]. The GitHub callback itself is excluded:
/// it must serve whichever host GitHub was registered with.
const CANONICALIZED_PATHS: [&str; 3] = ["/auth/device", "/auth/github", "/ui/login"];

/// Redirects `localhost`-alias requests for the auth entry points to
/// `127.0.0.1` (see `OriginPolicy::canonical_loopback_location`).
pub async fn canonical_loopback_redirect(
    State(policy): State<OriginPolicy>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(req.method(), &Method::GET | &Method::HEAD)
        && CANONICALIZED_PATHS.contains(&req.uri().path())
        && let Some(path_and_query) = req
            .uri()
            .path_and_query()
            .map(axum::http::uri::PathAndQuery::as_str)
        && let Some(location) =
            policy.canonical_loopback_location(req.headers(), peer_ip(&req), path_and_query)
        && let Ok(location) = HeaderValue::from_str(&location)
    {
        return (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    }
    next.run(req).await
}

/// Applies [`OriginPolicy::same_origin`] to every non-GET/HEAD request,
/// logging refusals. Shared by every transport that guards posts.
pub fn admits_post(policy: &OriginPolicy, req: &mut Request) -> bool {
    if matches!(req.method(), &Method::GET | &Method::HEAD) {
        return true;
    }
    // Proxies speaking origin-form may omit `Host` and carry the authority
    // only in the request URI; restore it for the check.
    if req.headers().get(header::HOST).is_none()
        && let Some(authority) = req.uri().authority().map(|a| a.as_str().to_owned())
        && let Ok(host) = HeaderValue::from_str(&authority)
    {
        req.headers_mut().insert(header::HOST, host);
    }
    if policy.same_origin(req.headers(), peer_ip(req)) {
        return true;
    }
    let headers = req.headers();
    tracing::warn!(
        method = %req.method(),
        path = %req.uri().path(),
        origin = ?headers.get(header::ORIGIN),
        referer = ?headers.get(header::REFERER),
        host = ?headers.get(header::HOST),
        forwarded_host = ?headers.get("x-forwarded-host"),
        forwarded_port = ?headers.get("x-forwarded-port"),
        forwarded = ?headers.get("forwarded"),
        "rejecting cross-origin state-changing request"
    );
    false
}

/// Middleware form of [`admits_post`] for the browser routes.
pub async fn reject_cross_origin_post(
    State(policy): State<OriginPolicy>,
    mut req: Request,
    next: Next,
) -> Response {
    if !admits_post(&policy, &mut req) {
        return ApiError::forbidden("cross-origin request rejected").into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        use axum::http::HeaderName;
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn plain() -> OriginPolicy {
        OriginPolicy::new(Vec::new(), None)
    }

    fn trusted() -> OriginPolicy {
        OriginPolicy::new(vec![IpCidr::parse("198.51.100.0/24").unwrap()], None)
    }

    fn anchored() -> OriginPolicy {
        OriginPolicy::new(
            Vec::new(),
            Some(Url::parse("https://factory.example.com").unwrap()),
        )
    }

    const TRUSTED_PEER: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    const UNTRUSTED_PEER: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));

    #[test]
    fn canonical_loopback_location_rewrites_only_localhost_aliases() {
        let plain = plain();
        assert_eq!(
            plain
                .canonical_loopback_location(
                    &headers_with(&[("host", "localhost:8888")]),
                    None,
                    "/auth/device?user_code=ABCD2345"
                )
                .as_deref(),
            Some("http://127.0.0.1:8888/auth/device?user_code=ABCD2345")
        );
        assert_eq!(
            plain
                .canonical_loopback_location(
                    &headers_with(&[("host", "app.localhost")]),
                    None,
                    "/ui/login"
                )
                .as_deref(),
            Some("http://127.0.0.1/ui/login")
        );
        // Already-canonical and public hosts are untouched.
        assert_eq!(
            plain.canonical_loopback_location(
                &headers_with(&[("host", "127.0.0.1:8888")]),
                None,
                "/ui/login"
            ),
            None
        );
        assert_eq!(
            plain.canonical_loopback_location(
                &headers_with(&[("host", "factory.example.com")]),
                None,
                "/ui/login"
            ),
            None
        );
        // An untrusted peer's X-Forwarded-Host is ignored: the request is
        // still addressed to Host=localhost, so it is canonicalized.
        assert!(
            plain
                .canonical_loopback_location(
                    &headers_with(&[
                        ("host", "localhost:8888"),
                        ("x-forwarded-host", "factory.example.com"),
                    ]),
                    UNTRUSTED_PEER,
                    "/ui/login"
                )
                .is_some()
        );
        // A trusted proxy's public host is honored: no rewrite.
        assert_eq!(
            trusted().canonical_loopback_location(
                &headers_with(&[
                    ("host", "localhost:8888"),
                    ("x-forwarded-host", "factory.example.com"),
                ]),
                TRUSTED_PEER,
                "/ui/login"
            ),
            None
        );
        // The configured anchor wins over everything.
        assert_eq!(
            anchored().canonical_loopback_location(
                &headers_with(&[("host", "localhost:8888")]),
                None,
                "/ui/login"
            ),
            None
        );
        // Anchored to the 127.0.0.1 literal (Compose default): a browser on
        // the localhost alias is still redirected to the anchor, otherwise
        // its sign-in post fails the same-origin check against the anchor.
        let anchored_loopback = OriginPolicy::new(
            Vec::new(),
            Some(Url::parse("http://127.0.0.1:8888").unwrap()),
        );
        assert_eq!(
            anchored_loopback
                .canonical_loopback_location(
                    &headers_with(&[("host", "localhost:8888")]),
                    None,
                    "/ui/login"
                )
                .as_deref(),
            Some("http://127.0.0.1:8888/ui/login")
        );
        // Port mismatch: no redirect across ports.
        assert_eq!(
            anchored_loopback.canonical_loopback_location(
                &headers_with(&[("host", "localhost:9999")]),
                None,
                "/ui/login"
            ),
            None
        );
        // Anchored to `localhost`: do not redirect to the same authority.
        let anchored_localhost = OriginPolicy::new(
            Vec::new(),
            Some(Url::parse("http://localhost:8888").unwrap()),
        );
        let localhost_host = headers_with(&[("host", "localhost:8888")]);
        assert_eq!(
            anchored_localhost.canonical_loopback_location(&localhost_host, None, "/ui/login"),
            None
        );
    }

    #[test]
    fn canonical_loopback_location_normalizes_localhost_anchor_variants() {
        let anchored_localhost = OriginPolicy::new(
            Vec::new(),
            Some(Url::parse("http://localhost:8888").unwrap()),
        );
        assert_eq!(
            anchored_localhost.canonical_loopback_location(
                &headers_with(&[("host", "LOCALHOST.:8888")]),
                None,
                "/ui/login"
            ),
            None
        );
        assert_eq!(
            anchored_localhost
                .canonical_loopback_location(
                    &headers_with(&[("host", "app.localhost:8888")]),
                    None,
                    "/ui/login"
                )
                .as_deref(),
            Some("http://localhost:8888/ui/login")
        );
        let anchored_localhost_default_port =
            OriginPolicy::new(Vec::new(), Some(Url::parse("http://localhost").unwrap()));
        assert_eq!(
            anchored_localhost_default_port.canonical_loopback_location(
                &headers_with(&[("host", "localhost")]),
                None,
                "/ui/login"
            ),
            None
        );
    }

    #[test]
    fn callback_authority_prefers_browser_loopback_alias() {
        // Anchored to 127.0.0.1 (docker-compose default) but the browser is
        // on localhost: the callback must stay on localhost or the
        // host-only state cookie never reaches it.
        let anchored_loopback = OriginPolicy::new(
            Vec::new(),
            Some(Url::parse("http://127.0.0.1:8888").unwrap()),
        );
        assert_eq!(
            anchored_loopback
                .callback_authority(&headers_with(&[("host", "localhost:8888")]), None)
                .as_deref(),
            Some("localhost:8888")
        );
        assert_eq!(
            anchored_loopback
                .callback_authority(&headers_with(&[("host", "127.0.0.1:8888")]), None)
                .as_deref(),
            Some("127.0.0.1:8888")
        );
        // Port mismatch or a non-loopback browser host keeps the anchor.
        assert_eq!(
            anchored_loopback
                .callback_authority(&headers_with(&[("host", "localhost:9999")]), None)
                .as_deref(),
            Some("127.0.0.1:8888")
        );
        assert_eq!(
            anchored_loopback
                .callback_authority(&headers_with(&[("host", "factory.example.com:8888")]), None)
                .as_deref(),
            Some("127.0.0.1:8888")
        );
        // A public anchor is never overridden by a loopback Host.
        assert_eq!(
            anchored()
                .callback_authority(&headers_with(&[("host", "localhost:8888")]), None)
                .as_deref(),
            Some("factory.example.com")
        );
        // No anchor: the browser authority is already effective.
        assert_eq!(
            plain()
                .callback_authority(&headers_with(&[("host", "localhost:8888")]), None)
                .as_deref(),
            Some("localhost:8888")
        );
    }

    #[test]
    fn same_origin_direct_requests() {
        let plain = plain();
        assert!(plain.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("origin", "http://127.0.0.1:8888")
            ]),
            None
        ));
        assert!(plain.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("referer", "http://alice@127.0.0.1:8888/ui/login")
            ]),
            None
        ));
        assert!(plain.same_origin(
            &headers_with(&[("host", "[::1]:8888"), ("origin", "http://[::1]:8888")]),
            None
        ));
        assert!(plain.same_origin(&headers_with(&[("host", "127.0.0.1:8888")]), None));
        assert!(plain.same_origin(
            &headers_with(&[("host", "localhost:8888"), ("origin", "null")]),
            None
        ));
        // Scheme mismatch: an https origin must not match a direct http
        // request, even with a default port.
        assert!(!plain.same_origin(
            &headers_with(&[
                ("host", "factory.example.com:443"),
                ("origin", "https://factory.example.com")
            ]),
            None
        ));
        assert!(!plain.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("origin", "https://evil.example")
            ]),
            None
        ));
        // Non-UTF-8 Origin/Referer fails closed.
        let mut headers = headers_with(&[("host", "127.0.0.1:8888")]);
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        assert!(!plain.same_origin(&headers, None));
        let mut headers = headers_with(&[("host", "127.0.0.1:8888")]);
        headers.insert(header::REFERER, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(!plain.same_origin(&headers, None));
    }

    #[test]
    fn same_origin_trusted_proxy() {
        let trusted = trusted();
        assert!(trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://factory.example.com"),
            ]),
            TRUSTED_PEER
        ));
        assert!(trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("x-forwarded-port", "8443"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://factory.example.com:8443"),
            ]),
            TRUSTED_PEER
        ));
        assert!(trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                (
                    "forwarded",
                    "for=203.0.113.1;proto=https;host=\"factory.example.com\""
                ),
                ("origin", "https://factory.example.com"),
            ]),
            TRUSTED_PEER
        ));
        assert!(trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                (
                    "forwarded",
                    "host=factory.example.com:8443, for=203.0.113.1"
                ),
                ("x-forwarded-proto", "https"),
                ("origin", "https://factory.example.com:8443"),
            ]),
            TRUSTED_PEER
        ));
        // Default-port normalization under the trusted proxy's scheme.
        assert!(trusted.same_origin(
            &headers_with(&[
                ("host", "factory.example.com:443"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://factory.example.com")
            ]),
            TRUSTED_PEER
        ));
        // The same headers from an untrusted peer are ignored: the
        // effective authority is Host and the scheme is http, so the
        // spoofed https origin is rejected.
        assert!(!trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://factory.example.com"),
            ]),
            UNTRUSTED_PEER
        ));
        assert!(!plain().same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("origin", "http://factory.example.com"),
            ]),
            UNTRUSTED_PEER
        ));
        // Cross-origin is still rejected behind a trusted proxy.
        assert!(!trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://evil.example"),
            ]),
            TRUSTED_PEER
        ));
        assert!(!trusted.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("forwarded", "host=other.example.com"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://factory.example.com"),
            ]),
            TRUSTED_PEER
        ));
    }

    #[test]
    fn same_origin_anchored_to_public_base_url() {
        let anchored = anchored();
        // Host and forwarding headers are irrelevant: only the anchor counts.
        assert!(anchored.same_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "evil.example"),
                ("x-forwarded-proto", "http"),
                ("origin", "https://factory.example.com"),
            ]),
            UNTRUSTED_PEER
        ));
        assert!(!anchored.same_origin(
            &headers_with(&[
                ("host", "factory.example.com"),
                ("origin", "http://factory.example.com"),
            ]),
            None
        ));
        assert!(!anchored.same_origin(
            &headers_with(&[
                ("host", "factory.example.com"),
                ("origin", "https://evil.example"),
            ]),
            None
        ));
        assert!(anchored.request_is_https(&HeaderMap::new(), None));
        assert!(!plain().request_is_https(
            &headers_with(&[("x-forwarded-proto", "https")]),
            UNTRUSTED_PEER
        ));
        assert!(trusted().request_is_https(
            &headers_with(&[("x-forwarded-proto", "https")]),
            TRUSTED_PEER
        ));
    }

    #[test]
    fn loopback_detection_covers_aliases_and_rejects_lookalikes() {
        let plain = plain();
        for host in [
            "localhost:8888",
            "LOCALHOST",
            "app.localhost:8888",
            "127.0.0.1:8888",
            "127.0.0.2:8888",
            "[::1]:8888",
            "localhost.:8888",
        ] {
            assert!(
                plain.request_host_is_loopback(&headers_with(&[("host", host)]), None),
                "{host} is loopback"
            );
        }
        // An untrusted peer's X-Forwarded-Host cannot widen the CSP.
        assert!(!plain.request_host_is_loopback(
            &headers_with(&[
                ("host", "factory.example.com"),
                ("x-forwarded-host", "localhost:8888"),
            ]),
            UNTRUSTED_PEER
        ));
        // A trusted proxy's forwarded loopback host is honored.
        assert!(trusted().request_host_is_loopback(
            &headers_with(&[
                ("host", "factory.example.com"),
                ("x-forwarded-host", "localhost:8888"),
            ]),
            TRUSTED_PEER
        ));
        // The anchor is never loopback-spoofable either.
        assert!(
            !anchored()
                .request_host_is_loopback(&headers_with(&[("host", "localhost:8888")]), None)
        );
        for host in [
            "factory.example.com",
            "evil-localhost.com",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "192.168.1.10:8888",
        ] {
            assert!(
                !plain.request_host_is_loopback(&headers_with(&[("host", host)]), None),
                "{host} is not loopback"
            );
        }
        assert!(!plain.request_host_is_loopback(&HeaderMap::new(), None));
    }
}

#[cfg(test)]
mod callback_origin_tests {
    use super::*;
    use axum::http::HeaderName;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn trusted_policy() -> OriginPolicy {
        OriginPolicy::new(vec![IpCidr::parse("198.51.100.0/24").unwrap()], None)
    }

    const TRUSTED_PEER: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7)));
    const UNTRUSTED_PEER: Option<IpAddr> =
        Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9)));

    #[test]
    fn callback_origin_uses_effective_authority_and_rejects_injection() {
        let trusted = trusted_policy();
        let forwarded_host = trusted.callback_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("x-forwarded-port", "8443"),
                ("x-forwarded-proto", "https"),
            ]),
            TRUSTED_PEER,
        );
        assert_eq!(
            forwarded_host.as_ref().map(Url::as_str),
            Some("https://factory.example.com:8443/")
        );

        let rfc7239 = trusted.callback_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("forwarded", "for=203.0.113.1;host=\"proxy.example.com\""),
                ("x-forwarded-proto", "https"),
            ]),
            TRUSTED_PEER,
        );
        assert_eq!(
            rfc7239.as_ref().map(Url::as_str),
            Some("https://proxy.example.com/")
        );

        // The same forwarding headers from an untrusted peer are ignored:
        // the callback stays on the Host authority over http.
        let spoofed = trusted.callback_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "attacker.example"),
                ("x-forwarded-proto", "https"),
            ]),
            UNTRUSTED_PEER,
        );
        assert_eq!(
            spoofed.as_ref().map(Url::as_str),
            Some("http://127.0.0.1:8888/")
        );

        // The configured anchor wins over spoofed headers from any peer.
        let anchored = OriginPolicy::new(
            Vec::new(),
            Some(Url::parse("https://factory.example.com").unwrap()),
        );
        let anchored_url = anchored.callback_origin(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "attacker.example"),
            ]),
            UNTRUSTED_PEER,
        );
        assert_eq!(
            anchored_url.as_ref().map(Url::as_str),
            Some("https://factory.example.com/")
        );

        let raw_host = trusted.callback_origin(&headers_with(&[("host", "localhost:8888")]), None);
        assert_eq!(
            raw_host.as_ref().map(Url::as_str),
            Some("http://localhost:8888/")
        );

        let default_host = trusted.callback_origin(&HeaderMap::new(), None);
        assert_eq!(
            default_host.as_ref().map(Url::as_str),
            Some("http://127.0.0.1/")
        );

        for bad in ["evil.example/path?", "user@evil.example"] {
            assert!(
                trusted
                    .callback_origin(&headers_with(&[("x-forwarded-host", bad)]), TRUSTED_PEER)
                    .is_none(),
                "must reject smuggled authority {bad:?}"
            );
        }
    }

    #[test]
    fn api_callback_origin_moves_localhost_to_the_ip_literal() {
        for (host, expected) in [
            ("localhost:8888", "http://127.0.0.1:8888/"),
            ("factory.example.com", "http://factory.example.com/"),
        ] {
            let origin =
                trusted_policy().api_callback_origin(&headers_with(&[("host", host)]), None);
            assert_eq!(origin.as_ref().map(Url::as_str), Some(expected));
        }
    }
}
