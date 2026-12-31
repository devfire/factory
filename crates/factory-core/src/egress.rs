//! Single source of truth for outbound egress host matching, IP
//! classification, and validated DNS resolution (SSRF defence).
//! `factory-core` stays reqwest-free: callers pin the returned addresses
//! in their own HTTP client.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const DNS_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid egress allowlist entry `{0}`")]
pub struct EgressParseError(pub String);

/// One allowlisted egress endpoint: exact host or `*.suffix`, optional port (default 443).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EgressHost {
    host: String,
    port: Option<u16>,
    wildcard: bool,
}

impl EgressHost {
    /// Parses `host`, `host:port`, `*.suffix`, or `*.suffix:port`.
    /// # Errors
    /// Returns [`EgressParseError`] for malformed/overly broad entries.
    pub fn parse(raw: &str) -> Result<Self, EgressParseError> {
        let raw = raw.trim();
        let invalid = || EgressParseError(raw.to_owned());
        if raw.is_empty()
            || raw.contains(['/', '\\', '?', '#', '@', '%'])
            || raw.contains(char::is_whitespace)
        {
            return Err(invalid());
        }
        let (wildcard, rest) = if let Some(suffix) = raw.strip_prefix("*.") {
            (true, suffix)
        } else if raw.contains('*') {
            return Err(invalid());
        } else {
            (false, raw)
        };
        let (host_raw, port) = split_host_port(rest).ok_or_else(invalid)?;
        if port == Some(0) {
            return Err(invalid());
        }
        let host = normalize_host(host_raw).ok_or_else(invalid)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            if wildcard {
                return Err(invalid());
            }
            return Ok(Self {
                host: ip.to_string(),
                port,
                wildcard,
            });
        }
        if !is_valid_dns_name(&host) {
            return Err(invalid());
        }
        if wildcard && host.split('.').count() < 2 {
            return Err(invalid());
        }
        Ok(Self {
            host,
            port,
            wildcard,
        })
    }

    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port.unwrap_or(443) != port {
            return false;
        }
        let Some(host) = normalize_host(host) else {
            return false;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return !self.wildcard && ip.to_string() == self.host;
        }
        if self.wildcard {
            let Some(prefix) = host.strip_suffix(&self.host) else {
                return false;
            };
            prefix.len() > 1 && prefix.ends_with('.') && !prefix.starts_with('.')
        } else {
            host == self.host
        }
    }
}

/// Parses a comma-separated egress allowlist.
/// # Errors
/// Returns [`EgressParseError`] if any entry fails [`EgressHost::parse`].
pub fn parse_egress_allowlist(csv: &str) -> Result<Vec<EgressHost>, EgressParseError> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(EgressHost::parse)
        .collect()
}

fn normalize_host(raw: &str) -> Option<String> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(raw);
    let lowered = inner.to_ascii_lowercase();
    let stripped = lowered.strip_suffix('.').unwrap_or(&lowered);
    if stripped.is_empty() || stripped.ends_with('.') || stripped.contains("..") {
        return None;
    }
    Some(stripped.to_owned())
}

fn split_host_port(rest: &str) -> Option<(&str, Option<u16>)> {
    if let Some(after) = rest.strip_prefix('[') {
        let (host, tail) = after.split_once(']')?;
        let port = match tail {
            "" => None,
            _ => Some(tail.strip_prefix(':')?.parse::<u16>().ok()?),
        };
        return Some((host, port));
    }
    if rest.parse::<IpAddr>().is_ok() {
        return Some((rest, None));
    }
    match rest.rsplit_once(':') {
        Some((host, port)) => Some((host, Some(port.parse::<u16>().ok()?))),
        None => Some((rest, None)),
    }
}

fn is_valid_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn unwrap_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Addresses that must never be dialed, even for allowlisted hosts:
/// loopback, link-local/metadata, unspecified, multicast, broadcast,
/// documentation, benchmarking, reserved and translation prefixes.
#[must_use]
pub fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match unwrap_mapped(ip) {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // Cloud metadata endpoints that look public/private:
        // Alibaba Cloud 100.100.100.200 (CGNAT), Azure 168.63.129.16.
        || ip == Ipv4Addr::new(100, 100, 100, 200)
        || ip == Ipv4Addr::new(168, 63, 129, 16)
        || a == 0
        // Only 192.0.0.0/24 (IETF protocol assignments) is special-purpose;
        // the rest of 192.0.0.0/16 is ordinary public space. 192.0.2.0/24
        // (TEST-NET-1) is already covered by is_documentation().
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..=19).contains(&b))
        || a >= 240
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // Deprecated IPv4-compatible ::a.b.c.d: embedded address decides.
    if seg[..6] == [0, 0, 0, 0, 0, 0] && !(seg[6] == 0 && seg[7] <= 1) {
        let embedded = Ipv4Addr::new(
            u8::try_from(seg[6] >> 8).unwrap_or(0),
            u8::try_from(seg[6] & 0xff).unwrap_or(0),
            u8::try_from(seg[7] >> 8).unwrap_or(0),
            u8::try_from(seg[7] & 0xff).unwrap_or(0),
        );
        if is_blocked_v4(embedded) || is_private_v4(embedded) {
            return true;
        }
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unicast_link_local()
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
        || (seg[0] == 0x2001 && seg[1] == 0x0002)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b)
        // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765): translation prefix,
        // never dialed directly; embedded v4 metadata is not decoded by
        // to_ipv4_mapped, so block the whole prefix like 64:ff9b::/96.
        || (seg[..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0)
        // AWS IMDS over IPv6 (ULA, otherwise PrivateAllowed-eligible).
        || ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        // Google Cloud metadata over IPv6 (ULA, otherwise
        // PrivateAllowed-eligible); the Metadata-Flavor header Google
        // requires limits what can be read, but the address is still
        // never dialed.
        || ip == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        || seg[0] == 0x2002
        || (seg[0] == 0x2001 && seg[1] == 0)
        || seg[0] & 0xffc0 == 0xfec0
        || (seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0010)
        || (seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0020)
}

/// RFC1918 / CGNAT / ULA private addresses (incl. IPv4-mapped forms).
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match unwrap_mapped(ip) {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private() || (a == 100 && (64..=127).contains(&b))
}

/// Which resolved addresses a destination may use. Always-blocked addresses
/// are refused in every scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressScope {
    /// Public addresses only.
    Public,
    /// Public and private addresses: the destination's `host:port` is allowlisted.
    PrivateAllowed,
}

impl AddressScope {
    #[must_use]
    pub fn allows(self, ip: IpAddr) -> bool {
        if is_always_blocked_ip(ip) {
            return false;
        }
        match self {
            Self::Public => !is_private_ip(ip),
            Self::PrivateAllowed => true,
        }
    }
}

/// Egress policy: public addresses allowed; private only for allowlisted
/// `host:port`s; always-blocked never.
#[derive(Debug, Clone, Default)]
pub struct EgressNetworkPolicy {
    pub private_allowlist: Vec<EgressHost>,
}

impl EgressNetworkPolicy {
    #[must_use]
    pub fn new(private_allowlist: Vec<EgressHost>) -> Self {
        Self { private_allowlist }
    }

    /// Addresses `host` may use when dialed on `port`.
    #[must_use]
    pub fn scope_for(&self, host: &str, port: u16) -> AddressScope {
        if self.private_allowlist.iter().any(|e| e.matches(host, port)) {
            AddressScope::PrivateAllowed
        } else {
            AddressScope::Public
        }
    }

    #[must_use]
    pub fn allows_ip_for_host(&self, host: &str, port: u16, ip: IpAddr) -> bool {
        self.scope_for(host, port).allows(ip)
    }

    /// Applies the policy to a request URL; call this before every request.
    /// DNS resolvers in HTTP clients never learn the port, so the caller must
    /// resolve the host in the returned scope. IP literals skip the resolver
    /// altogether and are checked here.
    /// # Errors
    /// [`EgressResolveError::Blocked`] for a refused literal,
    /// [`EgressResolveError::InvalidHost`] for a URL without a host.
    pub fn scope_for_url(&self, url: &url::Url) -> Result<AddressScope, EgressResolveError> {
        let port = url.port_or_known_default().unwrap_or(443);
        let ip = match url.host().ok_or(EgressResolveError::InvalidHost)? {
            url::Host::Ipv4(v4) => IpAddr::V4(v4),
            url::Host::Ipv6(v6) => IpAddr::V6(v6),
            url::Host::Domain(host) => return Ok(self.scope_for(host, port)),
        };
        let scope = self.scope_for(&ip.to_string(), port);
        if scope.allows(ip) {
            Ok(scope)
        } else {
            Err(EgressResolveError::Blocked)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EgressResolveError {
    #[error("egress blocked: no allowed addresses for host")]
    Blocked,
    #[error("DNS resolution failed: {0}")]
    Dns(String),
    #[error("DNS resolution timed out")]
    Timeout,
    #[error("invalid egress host")]
    InvalidHost,
}

/// One address table for every outbound entry point (core resolver,
/// `factory-egress` pinned clients, git guard, repository-URL validation).
/// Entry-point tests iterate these lists and assert their own semantics
/// against them, so a classification change is checked everywhere at once.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    /// Never dialed in any scope, even for allowlisted hosts.
    pub const ALWAYS_BLOCKED_IPS: &[&str] = &[
        "127.0.0.1",
        "127.5.0.9",
        "0.0.0.0",
        "0.1.2.3",
        "169.254.169.254",
        "192.0.0.8",
        "192.0.2.1",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "fd20:ce::254",
        "::ffff:0:8.8.8.8",
        "::ffff:100.100.100.200",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "febf::ffff",
        "ff02::1",
        "2001:db8::1",
        "100::1",
        "2001:2::1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::1",
        "2002:7f00:1::1",
        "2001::7f00:1",
        "fec0::1",
        "2001:10::1",
        "2001:20::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",
    ];
    /// Dialed only for allowlisted `host:port`s (`AddressScope::PrivateAllowed`).
    pub const PRIVATE_IPS: &[&str] = &[
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.0.1",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
    ];
    /// Dialed in every scope.
    pub const PUBLIC_IPS: &[&str] = &[
        "8.8.8.8",
        "192.0.78.22",
        "1.1.1.1",
        "93.184.216.34",
        "172.32.0.1",
        "100.128.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:8.8.8.8",
        "::8.8.8.8",
    ];
}

/// Resolves `host:port`, keeping only addresses that `scope` allows.
/// IP literals are checked without DNS. Deduped in resolver order.
/// # Errors
/// [`EgressResolveError::Blocked`] if no allowed addresses remain.
pub async fn resolve_validated_addrs(
    scope: AddressScope,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, EgressResolveError> {
    let normalized = normalize_host(host).ok_or(EgressResolveError::InvalidHost)?;
    let candidates: Vec<SocketAddr> = if let Ok(ip) = normalized.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        if !is_valid_dns_name(&normalized) {
            return Err(EgressResolveError::InvalidHost);
        }
        let lookup = tokio::net::lookup_host((normalized.as_str(), port));
        let resolved = tokio::time::timeout(DNS_TIMEOUT, lookup)
            .await
            .map_err(|_| EgressResolveError::Timeout)?
            .map_err(|e| EgressResolveError::Dns(e.to_string()))?;
        resolved.collect()
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for addr in candidates {
        if scope.allows(addr.ip()) && seen.insert(addr) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        return Err(EgressResolveError::Blocked);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).unwrap()
    }

    #[test]
    fn blocks_loopback_metadata_and_mapped_forms() {
        // The shared table (see `test_support`) classifies exactly:
        // always-blocked is never private-only and never public.
        for s in test_support::ALWAYS_BLOCKED_IPS {
            assert!(is_always_blocked_ip(ip(s)), "{s}");
        }
        for s in test_support::PRIVATE_IPS {
            assert!(!is_always_blocked_ip(ip(s)) && is_private_ip(ip(s)), "{s}");
        }
        for s in test_support::PUBLIC_IPS {
            assert!(!is_always_blocked_ip(ip(s)) && !is_private_ip(ip(s)), "{s}");
        }
        // Allowlist can never resurrect loopback/metadata.
        let policy =
            EgressNetworkPolicy::new(parse_egress_allowlist("127.0.0.1,169.254.169.254").unwrap());
        assert!(!policy.allows_ip_for_host("127.0.0.1", 443, ip("127.0.0.1")));
        assert!(!policy.allows_ip_for_host("169.254.169.254", 443, ip("169.254.169.254")));
    }

    #[test]
    fn private_only_via_allowlist_public_allowed() {
        let empty = EgressNetworkPolicy::default();
        assert!(!empty.allows_ip_for_host("db.internal.example.com", 443, ip("10.1.2.3")));
        assert!(!empty.allows_ip_for_host("x.example.com", 443, ip("100.64.1.1")));
        assert!(!empty.allows_ip_for_host("x.example.com", 443, ip("fd00::1")));
        assert!(empty.allows_ip_for_host("example.com", 443, ip("93.184.216.34")));
        assert!(empty.allows_ip_for_host(
            "example.com",
            443,
            ip("2606:2800:220:1:248:1893:25c8:1946")
        ));
        let policy =
            EgressNetworkPolicy::new(parse_egress_allowlist("db.internal.example.com").unwrap());
        assert!(policy.allows_ip_for_host("db.internal.example.com", 443, ip("10.1.2.3")));
        assert!(!policy.allows_ip_for_host("db.internal.example.com", 8443, ip("10.1.2.3")));
        assert!(!policy.allows_ip_for_host("other.example.com", 443, ip("10.1.2.3")));
        assert!(is_private_ip(ip("::ffff:192.168.1.1")));
        assert!(is_private_ip(ip("100.64.0.1")));
        assert!(!is_private_ip(ip("8.8.8.8")));
    }

    #[tokio::test]
    async fn ip_literal_resolution_filters_blocked() {
        assert!(matches!(
            resolve_validated_addrs(AddressScope::Public, "127.0.0.1", 443).await,
            Err(EgressResolveError::Blocked)
        ));
        let ok = resolve_validated_addrs(AddressScope::Public, "93.184.216.34", 443)
            .await
            .unwrap();
        assert_eq!(ok, vec![SocketAddr::new(ip("93.184.216.34"), 443)]);
    }

    #[test]
    fn url_ip_literals_follow_policy() {
        let policy = EgressNetworkPolicy::new(parse_egress_allowlist("10.0.0.5").unwrap());
        let check = |u: &str| policy.scope_for_url(&url::Url::parse(u).unwrap());
        for u in [
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://169.254.169.254/",
            "https://[fe80::1]/",
            "https://10.0.0.6/",
            "https://[fd00::1]/",
            "https://[::ffff:10.0.0.6]/",
            "https://10.0.0.5:8443/",
        ] {
            assert!(check(u).is_err(), "{u}");
        }
        for u in [
            "https://93.184.216.34/",
            "https://10.0.0.5/",
            "https://example.com/",
        ] {
            assert!(check(u).is_ok(), "{u}");
        }
    }

    #[test]
    fn dns_names_reach_private_addresses_only_on_their_allowlisted_port() {
        let policy = EgressNetworkPolicy::new(
            parse_egress_allowlist("default.corp.example, custom.corp.example:8443").unwrap(),
        );
        for (url, scope) in [
            (
                "https://default.corp.example/",
                AddressScope::PrivateAllowed,
            ),
            ("https://default.corp.example:8443/", AddressScope::Public),
            (
                "https://custom.corp.example:8443/",
                AddressScope::PrivateAllowed,
            ),
            ("https://custom.corp.example/", AddressScope::Public),
        ] {
            let url = url::Url::parse(url).unwrap();
            assert_eq!(policy.scope_for_url(&url).unwrap(), scope, "{url}");
        }
    }

    #[test]
    fn allowlist_parse_rejects_broad_wildcards() {
        assert!(parse_egress_allowlist("*.com").is_err());
        assert!(parse_egress_allowlist("*").is_err());
        assert!(parse_egress_allowlist("example.com:0").is_err());
        assert_eq!(
            parse_egress_allowlist("*.example.com:8443").unwrap().len(),
            1
        );
    }
}
