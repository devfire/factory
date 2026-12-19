//! Same-origin enforcement for state-changing requests: forwarded-header
//! aware authority comparison plus the `reject_cross_origin_post` middleware.

use std::net::IpAddr;

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// Rejects cross-origin state-changing requests. If `Origin` (preferred) or
/// `Referer` is present, its authority must equal the request's effective
/// authority — this blocks cross-site and same-site-sibling-subdomain form
/// posts. Requests with neither header (non-browser clients) fall through
/// to the token check.
///
/// The effective authority is the public one the edge proxy reports
/// (`X-Forwarded-Host`, else the `host=` parameter of RFC 7239 `Forwarded`,
/// else `Host`): behind a TLS-terminating proxy the browser's `Origin` names
/// the public authority while `Host` may name the internal upstream, which
/// rejected legitimate logins. A public port carried only in
/// `X-Forwarded-Port` is re-attached. This trusts the forwarding headers
/// exactly as the https check trusts `X-Forwarded-Proto` — the edge
/// must strip or set them; a cross-site form post cannot forge them
/// (non-CORS-safelisted headers require a preflight the attacker's page
/// never passes).
///
/// Authorities compare after normalization: case-folded, userinfo and a
/// single trailing dot stripped, and the scheme's default port (`80`/`443`)
/// dropped — browsers omit default ports in `Origin` while proxies often
/// add them to `Host`, and vice versa.
///
/// The serialized opaque origin `Origin: null` (sandboxed/preview frames,
/// privacy modes) carries no authority to compare, so — like an absent
/// header — it falls through to the CSRF token checks. That stays safe:
/// every state-changing handler verifies a synchronizer token, and any
/// cross-site form post would still need that token.
#[must_use]
pub fn same_origin(headers: &HeaderMap) -> bool {
    let source = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER));
    let Some(source) = source.and_then(|v| v.to_str().ok()) else {
        return true;
    };
    if source.trim().eq_ignore_ascii_case("null") {
        return true;
    }
    let Some((scheme, rest)) = source.split_once("://") else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return false;
    }
    let Some(effective) = effective_authority(headers) else {
        return false;
    };
    normalize_authority(authority, &scheme) == normalize_authority(&effective, &scheme)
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

/// The `host=` parameter of the first RFC 7239 `Forwarded` element, if any.
fn forwarded_host_param(headers: &HeaderMap) -> Option<&str> {
    let first = headers
        .get("forwarded")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())?;
    first.split(';').find_map(|pair| {
        let (name, value) = pair.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("host") {
            return None;
        }
        let host = value.trim().trim_matches('"');
        (!host.is_empty()).then_some(host)
    })
}

/// Splits `authority` into host (userinfo stripped, IPv6 brackets kept) and
/// numeric port, when present.
pub(crate) fn split_authority(authority: &str) -> (String, Option<&str>) {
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

/// Public authority the browser addressed: the edge proxy's forwarded host
/// (with `X-Forwarded-Port` re-attached when the host carries no port), else
/// the RFC 7239 `Forwarded` host, else the request `Host`.
pub(crate) fn effective_authority(headers: &HeaderMap) -> Option<String> {
    if let Some(forwarded_host) = first_header_value(headers, "x-forwarded-host") {
        let (_, port) = split_authority(forwarded_host);
        return Some(match port {
            Some(_) => forwarded_host.to_owned(),
            None => match first_header_value(headers, "x-forwarded-port") {
                Some(port) if is_numeric_port(port) => format!("{forwarded_host}:{port}"),
                _ => forwarded_host.to_owned(),
            },
        });
    }
    if let Some(host) = forwarded_host_param(headers) {
        return Some(host.to_owned());
    }
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
}

/// True when the effective authority (see [`effective_authority`]) names a
/// loopback host: `localhost` (or a `*.localhost` subdomain, which browsers
/// resolve to loopback), or a loopback IP literal (`127.0.0.0/8`, `::1`).
/// Used to widen the CSP `'self'` sources on local dev deployments, where
/// the same server is reachable under several loopback aliases that are
/// distinct origins to a browser (`localhost:8888` vs `127.0.0.1:8888`).
#[must_use]
pub fn request_host_is_loopback(headers: &HeaderMap) -> bool {
    let Some(authority) = effective_authority(headers) else {
        return false;
    };
    let (host, _port) = split_authority(&authority);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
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

/// Canonical loopback location for an auth entry point, if the request was
/// addressed to a `localhost` alias: the same scheme/port/path+query on the
/// `127.0.0.1` literal. GitHub OAuth callbacks are registered for the IP
/// literal (README; RFC 8252 §7.3 prefers it over `localhost`), and cookies
/// are host-only — a flow started on `localhost` loses the OAuth state (and
/// session) cookie when GitHub redirects back to `127.0.0.1`, so every
/// sign-in failed with the generic login error. Canonicalizing at the entry
/// points keeps the whole browser journey on the registered host. Public
/// (non-loopback) hosts and non-auth paths are untouched.
#[must_use]
pub fn canonical_loopback_location(headers: &HeaderMap, path_and_query: &str) -> Option<String> {
    let authority = effective_authority(headers)?;
    let (host, port) = split_authority(&authority);
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if bare != "localhost" && !bare.ends_with(".localhost") {
        return None;
    }
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map_or("http", |p| {
            if p.trim().eq_ignore_ascii_case("https") {
                "https"
            } else {
                "http"
            }
        });
    let port = port.map_or(String::new(), |p| format!(":{p}"));
    Some(format!("{scheme}://127.0.0.1{port}{path_and_query}"))
}

/// Browser entry points of the sign-in/device journey, canonicalized by
/// [`canonical_loopback_redirect`]. The GitHub callback itself is excluded:
/// it must serve whichever host GitHub was registered with.
const CANONICALIZED_PATHS: [&str; 3] = ["/auth/device", "/auth/github", "/ui/login"];

/// Redirects `localhost`-alias requests for the auth entry points to
/// `127.0.0.1` (see [`canonical_loopback_location`]).
pub async fn canonical_loopback_redirect(req: Request, next: Next) -> Response {
    if matches!(req.method(), &Method::GET | &Method::HEAD)
        && CANONICALIZED_PATHS.contains(&req.uri().path())
        && let Some(path_and_query) = req.uri().path_and_query().map(|pq| pq.as_str())
        && let Some(location) =
            canonical_loopback_location(req.headers(), path_and_query)
        && let Ok(location) = HeaderValue::from_str(&location)
    {
        return (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    }
    next.run(req).await
}

/// Middleware applying `same_origin` to every non-GET/HEAD request.
pub async fn reject_cross_origin_post(mut req: Request, next: Next) -> Response {
    if !matches!(req.method(), &Method::GET | &Method::HEAD) {
        // Proxies speaking origin-form may omit `Host` and carry the
        // authority only in the request URI; restore it for the check.
        if req.headers().get(header::HOST).is_none()
            && let Some(authority) = req.uri().authority().map(|a| a.as_str().to_owned())
            && let Ok(host) = HeaderValue::from_str(&authority)
        {
            req.headers_mut().insert(header::HOST, host);
        }
        if !same_origin(req.headers()) {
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
            return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn canonical_loopback_location_rewrites_only_localhost_aliases() {
        assert_eq!(
            canonical_loopback_location(
                &headers_with(&[("host", "localhost:8888")]),
                "/auth/device?user_code=ABCD2345"
            )
            .as_deref(),
            Some("http://127.0.0.1:8888/auth/device?user_code=ABCD2345")
        );
        assert_eq!(
            canonical_loopback_location(
                &headers_with(&[("host", "app.localhost")]),
                "/ui/login"
            )
            .as_deref(),
            Some("http://127.0.0.1/ui/login")
        );
        // Already-canonical, public, and proxied-public hosts are untouched.
        assert_eq!(
            canonical_loopback_location(
                &headers_with(&[("host", "127.0.0.1:8888")]),
                "/ui/login"
            ),
            None
        );
        assert_eq!(
            canonical_loopback_location(
                &headers_with(&[("host", "factory.example.com")]),
                "/ui/login"
            ),
            None
        );
        assert_eq!(
            canonical_loopback_location(
                &headers_with(&[
                    ("host", "localhost:8888"),
                    ("x-forwarded-host", "factory.example.com"),
                ]),
                "/ui/login"
            ),
            None
        );
    }

    #[test]
    fn same_origin_accepts_proxy_and_default_port_authorities() {
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("origin", "http://127.0.0.1:8888")
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("origin", "https://factory.example.com"),
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "factory.example.com:443"),
            ("origin", "https://factory.example.com")
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "factory.example.com"),
            ("origin", "https://factory.example.com:443")
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "Factory.Example.COM."),
            ("origin", "https://factory.example.com")
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("referer", "http://alice@127.0.0.1:8888/ui/login")
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "[::1]:8888"),
            ("origin", "http://[::1]:8888")
        ])));
        assert!(same_origin(&headers_with(&[("host", "127.0.0.1:8888")])));
        assert!(same_origin(&headers_with(&[
            ("host", "localhost:8888"),
            ("origin", "null")
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("x-forwarded-port", "8443"),
            ("origin", "https://factory.example.com:8443"),
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com:8443"),
            ("x-forwarded-port", "9999"),
            ("origin", "https://factory.example.com:8443"),
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            (
                "forwarded",
                "for=203.0.113.1;proto=https;host=\"factory.example.com\""
            ),
            ("origin", "https://factory.example.com"),
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            (
                "forwarded",
                "host=factory.example.com:8443, for=203.0.113.1"
            ),
            ("origin", "https://factory.example.com:8443"),
        ])));
    }

    #[test]
    fn same_origin_still_rejects_cross_origin() {
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("origin", "https://evil.example")
        ])));
        assert!(!same_origin(&headers_with(&[
            ("host", "factory.example.com"),
            ("origin", "https://evil.factory.example.com")
        ])));
        assert!(!same_origin(&headers_with(&[
            ("host", "factory.example.com:8443"),
            ("origin", "https://factory.example.com")
        ])));
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("origin", "https://evil.example"),
        ])));
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("x-forwarded-port", "8443"),
            ("origin", "https://factory.example.com"),
        ])));
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("forwarded", "host=other.example.com"),
            ("origin", "https://factory.example.com"),
        ])));
    }

    #[test]
    fn loopback_detection_covers_aliases_and_rejects_lookalikes() {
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
                request_host_is_loopback(&headers_with(&[("host", host)])),
                "{host} is loopback"
            );
        }
        // Forwarded host wins over Host, as in same_origin.
        assert!(request_host_is_loopback(&headers_with(&[
            ("host", "factory.example.com"),
            ("x-forwarded-host", "localhost:8888"),
        ])));
        for host in [
            "factory.example.com",
            "evil-localhost.com",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "192.168.1.10:8888",
        ] {
            assert!(
                !request_host_is_loopback(&headers_with(&[("host", host)])),
                "{host} is not loopback"
            );
        }
        assert!(!request_host_is_loopback(&HeaderMap::new()));
    }
}
