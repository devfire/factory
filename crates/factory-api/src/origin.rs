//! Same-origin enforcement for state-changing requests: forwarded-header
//! aware authority comparison plus the `reject_cross_origin_post` middleware.

mod authority;
mod middleware;
#[cfg(test)]
mod tests;

pub use authority::{is_opaque_origin, split_authority};
pub use middleware::{
    MaybeConnectInfo, admits_post, canonical_loopback_redirect, connect_peer, peer_ip,
    reject_cross_origin_post,
};

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, header};
use url::Url;

use self::authority::{
    authority_host_is_loopback, bare_origin, first_header_value, forwarded_param, is_numeric_port,
    normalize_authority,
};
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
