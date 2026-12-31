//! Server configuration, readiness check port, and trusted-proxy CIDR parsing.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use factory_core::error::StoreError;

use crate::middleware::{LOGIN_ATTEMPTS_PER_MINUTE, LoginRateLimiter};

/// Storage readiness probe abstraction so `factory-api` remains decoupled from `sqlx`.
#[async_trait]
pub trait ReadinessCheck: Send + Sync + 'static {
    async fn check_ready(&self) -> Result<(), StoreError>;
}

/// An IPv4/IPv6 CIDR range (e.g. `10.0.0.0/8`, `2001:db8::/32`, or a bare
/// address meaning a single host). Used to decide whether the TCP peer of a
/// request is a trusted reverse proxy whose `X-Forwarded-For` may be believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    /// The range, with host bits already masked off.
    net: ipnet::IpNet,
}

impl IpCidr {
    /// Parses `"10.0.0.0/8"`-style notation; a bare address is a /32 or /128
    /// host route. Host bits in the address are masked off.
    ///
    /// # Errors
    ///
    /// Returns [`IpCidrParseError`] for a malformed address or prefix length.
    pub fn parse(value: &str) -> Result<Self, IpCidrParseError> {
        let (addr, prefix) = match value.split_once('/') {
            Some((addr, prefix)) => {
                let prefix_len: u8 = prefix
                    .trim()
                    .parse()
                    .map_err(|_| IpCidrParseError(value.to_owned()))?;
                (addr.trim(), Some(prefix_len))
            }
            None => (value.trim(), None),
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| IpCidrParseError(value.to_owned()))?;
        let ip = normalize_ip(ip);
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = prefix.unwrap_or(max_prefix);
        if prefix_len > max_prefix {
            return Err(IpCidrParseError(value.to_owned()));
        }
        let net =
            ipnet::IpNet::new(ip, prefix_len).map_err(|_| IpCidrParseError(value.to_owned()))?;
        // Store the truncated network so equality matches the masked
        // representation the hand-written parser produced.
        let net = ipnet::IpNet::new(net.network(), prefix_len)
            .map_err(|_| IpCidrParseError(value.to_owned()))?;
        Ok(Self { net })
    }

    /// Whether `ip` falls in this range. IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`) are compared as their IPv4 form so a proxy reached
    /// over a dual-stack socket still matches an IPv4 CIDR.
    #[must_use]
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.net.contains(&normalize_ip(*ip))
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Error returned by [`IpCidr::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCidrParseError(String);

impl fmt::Display for IpCidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CIDR: {:?}", self.0)
    }
}

impl std::error::Error for IpCidrParseError {}

/// Server configuration for `factory-api`.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Whether `repo_url` may reference local paths / `file://` (default: `false`).
    pub allow_local_repos: bool,
    /// Global maximum concurrent in-flight HTTP requests before load-shedding with `503`.
    pub max_concurrency: usize,
    /// Per-request handler timeout before returning `504 Gateway Timeout`.
    pub request_timeout: Duration,
    /// Maximum time to wait for in-flight requests to finish during shutdown before truncating.
    pub drain_timeout: Duration,
    /// CIDRs of reverse proxies whose `X-Forwarded-For` header is trusted for
    /// client-IP resolution (e.g. login rate limiting). Empty (default):
    /// never trust the header — the TCP peer address is the client, so a
    /// client cannot spoof its identity by sending the header itself.
    /// Only set this when the server is reachable exclusively through those
    /// proxies. The same CIDRs gate every other forwarding header
    /// (`X-Forwarded-Host`, `X-Forwarded-Proto`, RFC 7239 `Forwarded`):
    /// they are honored only when the TCP peer is inside one of these CIDRs.
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    /// Canonical public origin (`scheme://host[:port]`, no path/query) of this
    /// deployment, when served behind a proxy or under a public name. When set,
    /// it is the sole source of the effective authority and scheme used for
    /// OAuth callback URLs, cookie `Secure`, CSP loopback widening, and
    /// same-origin checks — client-supplied forwarding headers can never move
    /// them. `None` (default): derive from `Host` (plus forwarding headers
    /// from trusted proxies only, see [`Self::trusted_proxy_cidrs`]).
    pub public_base_url: Option<url::Url>,
    /// Local username/password login is enabled (no GitHub required).
    pub local_login_enabled: bool,
    /// Normalized username of the local account that manages local accounts
    /// (`--local-username`); `None`: nobody can over HTTP.
    pub local_operator: Option<String>,
    /// Attempt budget of the password routes and the browser sign-in; clones
    /// share it. Use [`Self::login_rate_limiter`].
    pub login_limiter: LoginRateLimiter,
    /// Shared HMAC-SHA256 secret verifying inbound GitHub App webhooks
    /// (`FACTORY_GITHUB_APP_WEBHOOK_SECRET`). Lives strictly on `serve`, never
    /// on workers. `None` causes `/webhooks/github` to fail closed with `401`.
    pub github_webhook_secret: Option<secrecy::SecretString>,
    /// The `iss` of trace export tokens (`FACTORY_OIDC_ISSUER`, defaulting to
    /// the public base URL). `None`: destinations cannot be created.
    pub oidc_issuer: Option<String>,
}

impl ApiConfig {
    /// The shared attempt budget, honoring the trusted proxies.
    #[must_use]
    pub fn login_rate_limiter(&self) -> LoginRateLimiter {
        self.login_limiter
            .clone()
            .trusting(self.trusted_proxy_cidrs.clone())
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            allow_local_repos: false,
            max_concurrency: 128,
            request_timeout: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(15),
            trusted_proxy_cidrs: Vec::new(),
            public_base_url: None,
            local_login_enabled: false,
            local_operator: None,
            login_limiter: LoginRateLimiter::new(LOGIN_ATTEMPTS_PER_MINUTE, Vec::new()),
            github_webhook_secret: None,
            oidc_issuer: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_cidr_contains_ipv4_and_ipv6() {
        let v4 = IpCidr::parse("10.0.0.0/8").unwrap();
        assert!(v4.contains(&"10.1.2.3".parse().unwrap()));
        assert!(!v4.contains(&"11.0.0.1".parse().unwrap()));
        assert!(!v4.contains(&"2001:db8::1".parse().unwrap()));

        let v6 = IpCidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(&"2001:db8:abcd::1".parse().unwrap()));
        assert!(!v6.contains(&"2001:db9::1".parse().unwrap()));

        // Bare address is a host route; host bits are masked off.
        assert!(
            IpCidr::parse("192.168.1.1")
                .unwrap()
                .contains(&"192.168.1.1".parse().unwrap())
        );
        assert!(
            !IpCidr::parse("192.168.1.1")
                .unwrap()
                .contains(&"192.168.1.2".parse().unwrap())
        );
        assert!(
            IpCidr::parse("10.1.2.3/8")
                .unwrap()
                .contains(&"10.9.9.9".parse().unwrap())
        );
        // /0 matches any address of the same family.
        assert!(
            IpCidr::parse("0.0.0.0/0")
                .unwrap()
                .contains(&"203.0.113.1".parse().unwrap())
        );
        // IPv4-mapped IPv6 compares as IPv4.
        assert!(v4.contains(&"::ffff:10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn ip_cidr_rejects_malformed_input() {
        assert!(IpCidr::parse("10.0.0.0/33").is_err());
        assert!(IpCidr::parse("2001:db8::/129").is_err());
        assert!(IpCidr::parse("not-an-ip").is_err());
        assert!(IpCidr::parse("10.0.0.0/-1").is_err());
        assert!(IpCidr::parse("").is_err());
    }
}
