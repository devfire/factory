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
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0
        || (a == 192 && b == 0)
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

/// Egress policy: public addresses allowed; private only for allowlisted hosts;
/// always-blocked never.
#[derive(Debug, Clone, Default)]
pub struct EgressNetworkPolicy {
    pub private_allowlist: Vec<EgressHost>,
}

impl EgressNetworkPolicy {
    #[must_use]
    pub fn new(private_allowlist: Vec<EgressHost>) -> Self {
        Self { private_allowlist }
    }

    #[must_use]
    pub fn allows_ip_for_host(&self, host: &str, port: u16, ip: IpAddr) -> bool {
        if is_always_blocked_ip(ip) {
            return false;
        }
        if is_private_ip(ip) {
            return self.private_allowlist.iter().any(|e| e.matches(host, port));
        }
        true
    }

    /// Applies the policy to a URL whose host is an IP literal. HTTP clients
    /// never consult their DNS resolver for literals, so call this before
    /// every request. Hostnames pass: the pinned resolver checks them.
    /// # Errors
    /// [`EgressResolveError::Blocked`] for a refused literal,
    /// [`EgressResolveError::InvalidHost`] for a URL without a host.
    pub fn check_ip_literal(&self, url: &url::Url) -> Result<(), EgressResolveError> {
        let ip = match url.host().ok_or(EgressResolveError::InvalidHost)? {
            url::Host::Ipv4(v4) => IpAddr::V4(v4),
            url::Host::Ipv6(v6) => IpAddr::V6(v6),
            url::Host::Domain(_) => return Ok(()),
        };
        let port = url.port_or_known_default().unwrap_or(443);
        if self.allows_ip_for_host(&ip.to_string(), port, ip) {
            Ok(())
        } else {
            Err(EgressResolveError::Blocked)
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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

/// Resolves `host:port`, filtering every address through `policy`.
/// IP literals are checked without DNS. Deduped in resolver order.
/// # Errors
/// [`EgressResolveError::Blocked`] if no allowed addresses remain.
pub async fn resolve_validated_addrs(
    policy: &EgressNetworkPolicy,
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
        if policy.allows_ip_for_host(&normalized, port, addr.ip()) && seen.insert(addr) {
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
        for s in [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "10.0.0.5",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(is_always_blocked_ip(ip(s)) || is_private_ip(ip(s)), "{s}");
        }
        assert!(is_always_blocked_ip(ip("127.0.0.1")));
        assert!(is_always_blocked_ip(ip("169.254.169.254")));
        assert!(is_always_blocked_ip(ip("::ffff:127.0.0.1")));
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
        let policy = EgressNetworkPolicy::default();
        assert!(matches!(
            resolve_validated_addrs(&policy, "127.0.0.1", 443).await,
            Err(EgressResolveError::Blocked)
        ));
        let ok = resolve_validated_addrs(&policy, "93.184.216.34", 443)
            .await
            .unwrap();
        assert_eq!(ok, vec![SocketAddr::new(ip("93.184.216.34"), 443)]);
    }

    #[test]
    fn url_ip_literals_follow_policy() {
        let policy = EgressNetworkPolicy::new(parse_egress_allowlist("10.0.0.5").unwrap());
        let check = |u: &str| policy.check_ip_literal(&url::Url::parse(u).unwrap());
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
