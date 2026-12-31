use super::*;

use std::net::Ipv4Addr;

use axum::http::{HeaderName, HeaderValue};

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
        !anchored().request_host_is_loopback(&headers_with(&[("host", "localhost:8888")]), None)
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

#[test]
fn callback_origin_uses_effective_authority_and_rejects_injection() {
    let trusted = trusted();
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
        let origin = trusted().api_callback_origin(&headers_with(&[("host", host)]), None);
        assert_eq!(origin.as_ref().map(Url::as_str), Some(expected));
    }
}
