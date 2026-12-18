use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::ProxyError;

/// One allowlisted egress endpoint for `CONNECT` tunnels: an exact host or
/// a `*.suffix` wildcard, with an optional port (default 443).
///
/// Hosts are stored normalized (lowercased, trailing dot stripped, IP
/// literals canonicalized). Wildcard suffixes must contain at least two
/// labels (`*.example.com`); bare `*` and public-suffix-only wildcards such
/// as `*.com` are rejected as overly broad.
///
/// Allowlisting is only the first gate: `CONNECT` additionally resolves the
/// host and refuses every non-public address (see [`is_blocked_egress_ip`]),
/// so an entry naming — or resolving to — loopback/private space is dead.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EgressHost {
    host: String,
    port: Option<u16>,
    wildcard: bool,
}

impl EgressHost {
    /// Parses `host`, `host:port`, `*.suffix`, or `*.suffix:port`.
    /// IPv6 literals take the bracketed form (`[::1]:443`) or stand alone
    /// without a port.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::InvalidEgress` if the entry is empty or contains
    /// a path, query, fragment, userinfo, `%`, or whitespace; uses a partial
    /// or bare wildcard; has port `0` or an unparsable port; is neither a
    /// valid IP literal nor a valid DNS name; or is a wildcard whose suffix
    /// has fewer than two labels.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let raw = raw.trim();
        let invalid = || ProxyError::InvalidEgress(raw.to_owned());
        if raw.is_empty()
            || raw.contains('/')
            || raw.contains('\\')
            || raw.contains('?')
            || raw.contains('#')
            || raw.contains('@')
            || raw.contains('%')
            || raw.contains(char::is_whitespace)
        {
            return Err(invalid());
        }
        let (wildcard, rest) = if let Some(suffix) = raw.strip_prefix("*.") {
            (true, suffix)
        } else if raw.contains('*') {
            // Bare `*`, `*suffix`, `a.*.com`, `**...`: no partial wildcards.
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
            // `*.com` / `*.internal`: one label away from everything.
            return Err(invalid());
        }
        Ok(Self {
            host,
            port,
            wildcard,
        })
    }

    /// Whether a `CONNECT` to `host:port` is allowed by this entry.
    /// Matching is case-insensitive and trailing-dot-insensitive; a wildcard
    /// requires the literal dot (`*.example.com` matches `a.example.com`
    /// but never `evil-example.com` or the bare `example.com`).
    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port.unwrap_or(443) != port {
            return false;
        }
        let Some(host) = normalize_host(host) else {
            return false;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            // IP targets only ever match IP entries (canonical string form).
            return !self.wildcard && ip.to_string() == self.host;
        }
        if self.wildcard {
            let Some(prefix) = host.strip_suffix(&self.host) else {
                return false;
            };
            // `prefix` must be `<label(s)>.`: the dot is mandatory and the
            // label part must be non-empty and well-formed.
            prefix.len() > 1 && prefix.ends_with('.') && !prefix.starts_with('.')
        } else {
            host == self.host
        }
    }
}

/// Parses a comma-separated egress allowlist (`host[:port]` entries).
///
/// # Errors
///
/// Returns `ProxyError::InvalidEgress` if any non-empty comma-separated
/// entry fails [`EgressHost::parse`].
pub fn parse_egress_allowlist(csv: &str) -> Result<Vec<EgressHost>, ProxyError> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(EgressHost::parse)
        .collect()
}

/// Lowercases, strips brackets around an IPv6 literal, and strips one
/// trailing dot. `None` for empty or double-dot-terminated input.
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

/// Splits `host[:port]`, tolerating bracketed IPv6 (`[::1]:443`) and bare
/// IP literals (a bare IPv6 literal has no port). `None` on malformed input.
fn split_host_port(rest: &str) -> Option<(&str, Option<u16>)> {
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let (host, tail) = after_bracket.split_once(']')?;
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

/// Whether `ip` must never be dialed by the credential proxy: loopback,
/// RFC1918/ULA private, link-local (incl. cloud metadata `169.254.169.254`),
/// CGNAT, unspecified, multicast, documentation/benchmarking/reserved
/// ranges, and IPv4 embedded in IPv6 (mapped, compatible, NAT64, 6to4,
/// Teredo — the embedded address decides, and those translation prefixes
/// are refused outright).
///
/// Deliberately an explicit deny-list over `std` predicates rather than
/// `IpAddr::is_global` (unstable): every range refused here is named.
#[must_use]
pub(crate) fn is_blocked_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0 // 0.0.0.0/8 "this host on this network"
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || (a == 192 && b == 0) // 192.0.0.0/24 IETF special registry
        || (a == 198 && (18..=19).contains(&b)) // 198.18.0.0/15 benchmarking
        || a >= 240 // 240.0.0.0/4 reserved (incl. broadcast)
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    let seg = ip.segments();
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        // Deprecated IPv4-compatible ::a.b.c.d (loopback/unspecified are
        // also caught by the predicates below).
        let embedded = Ipv4Addr::new(
            u8::try_from(seg[6] >> 8).unwrap_or(0),
            u8::try_from(seg[6] & 0xff).unwrap_or(0),
            u8::try_from(seg[7] >> 8).unwrap_or(0),
            u8::try_from(seg[7] & 0xff).unwrap_or(0),
        );
        if is_blocked_v4(embedded) {
            return true;
        }
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 discard
        || (seg[0] == 0x2001 && seg[1] == 0x0002) // 2001:2::/48 benchmarking
        || (seg[0] == 0x0064 && seg[1] == 0xff9b) // 64:ff9b::/96 NAT64 translation
        || seg[0] == 0x2002 // 2002::/16 6to4 translation
        || (seg[0] == 0x2001 && seg[1] == 0) // 2001::/32 Teredo translation
        || seg[0] & 0xffc0 == 0xfec0 // fec0::/10 site-local deprecated
        || (seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0010) // 2001:10::/28 ORCHID
        || (seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0020) // 2001:20::/28 ORCHIDv2
        || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff) // ::ffff:0:0:0/96
}
