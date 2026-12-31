//! Pure URL, authority, and forwarding-header parsing helpers for [`super::OriginPolicy`].

use std::net::IpAddr;

use axum::http::{HeaderMap, header};
use url::Url;

/// True for the serialized opaque origin `Origin: null`, which a sandboxed
/// frame sends whatever site embeds it.
pub fn is_opaque_origin(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin.as_bytes().trim_ascii().eq_ignore_ascii_case(b"null"))
}

pub(super) fn bare_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

/// First comma-separated value of a forwarding header, trimmed.
pub(super) fn first_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The value of the `param=` parameter of the first RFC 7239 `Forwarded`
/// element, if any.
pub(super) fn forwarded_param<'a>(headers: &'a HeaderMap, param: &str) -> Option<&'a str> {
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

pub(super) fn is_numeric_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

/// True when a bare host (no port, IPv6 brackets kept) is a loopback alias:
/// `localhost` (or a `*.localhost` subdomain, which browsers resolve to
/// loopback) or a loopback IP literal (`127.0.0.0/8`, `::1`).
pub(super) fn authority_host_is_loopback(host: &str) -> bool {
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
pub(super) fn normalize_authority(authority: &str, scheme: &str) -> String {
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
