//! Connection-time SSRF defence for host git (issue #121). `repo_url` is
//! tenant-controlled, so every network operation resolves its host afresh,
//! refuses non-public answers and pins git to the validated addresses; a DNS
//! name therefore cannot be re-resolved between the check and the connection.

use super::{GIT_PATH, ws_err};
use crate::forge::GitAuth;
use async_trait::async_trait;
use factory_core::egress::{EgressHost, EgressNetworkPolicy};
use factory_core::error::HarnessError;
use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::OnceCell;

const DNS_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_PORT: u16 = 22;
/// First git release that honours `http.curloptResolve`; older releases
/// ignore the key silently, which would leave HTTP(S) unpinned.
const CURLOPT_RESOLVE_SINCE: (u32, u32) = (2, 37);

/// Name resolution used by [`RemoteGuard`].
#[async_trait]
pub trait HostResolver: std::fmt::Debug + Send + Sync {
    /// Every address `host` currently resolves to.
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The operating system resolver.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

#[async_trait]
impl HostResolver for SystemResolver {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|addr| addr.ip()).collect())
    }
}

/// Which addresses host git may connect to. Public addresses are allowed;
/// RFC1918/CGNAT/ULA only for operator-trusted hosts; loopback, link-local
/// and metadata addresses never.
#[derive(Debug, Clone)]
pub struct RemoteGuard {
    policy: EgressNetworkPolicy,
    resolver: Arc<dyn HostResolver>,
    /// Lets tests serve remotes from loopback.
    #[cfg(test)]
    unrestricted: bool,
}

impl Default for RemoteGuard {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl RemoteGuard {
    /// `private_allowlist` entries without a port match 443; SSH remotes
    /// need `host:22`.
    #[must_use]
    pub fn new(private_allowlist: Vec<EgressHost>) -> Self {
        Self::with_resolver(private_allowlist, Arc::new(SystemResolver))
    }

    #[must_use]
    pub fn with_resolver(
        private_allowlist: Vec<EgressHost>,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        Self {
            policy: EgressNetworkPolicy::new(private_allowlist),
            resolver,
            #[cfg(test)]
            unrestricted: false,
        }
    }

    #[cfg(test)]
    pub(super) fn unrestricted(resolver: Arc<dyn HostResolver>) -> Self {
        Self {
            unrestricted: true,
            ..Self::with_resolver(Vec::new(), resolver)
        }
    }

    /// Resolves `host` and fails unless **every** answer is permitted: a
    /// mixed public/private answer is refused rather than filtered.
    async fn validated_ips(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, PinError> {
        let ips = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip]
        } else {
            tokio::time::timeout(DNS_TIMEOUT, self.resolver.resolve(host))
                .await
                .map_err(|_| PinError::Unresolved(format!("resolving `{host}` timed out")))?
                .map_err(|e| {
                    PinError::Unresolved(format!("could not resolve host `{host}`: {e}"))
                })?
        };
        if ips.is_empty() {
            return Err(PinError::Unresolved(format!(
                "could not resolve host `{host}`: no addresses"
            )));
        }
        #[cfg(test)]
        if self.unrestricted {
            return Ok(ips);
        }
        if ips
            .iter()
            .all(|ip| self.policy.allows_ip_for_host(host, port, *ip))
        {
            Ok(ips)
        } else {
            Err(PinError::Refused(format!(
                "refusing to connect to `{host}:{port}`: it resolves to a non-public address \
                 (an operator can trust a private forge with --git-private-allowlist)"
            )))
        }
    }
}

/// Why no connection may be attempted. Messages never carry addresses.
#[derive(Debug)]
pub(super) enum PinError {
    /// Permanent: policy or host configuration forbids it.
    Refused(String),
    /// Transient: DNS gave no usable answer.
    Unresolved(String),
}

/// What one git invocation must be run with.
#[derive(Debug)]
pub(super) struct Pinned {
    /// The only transport git may use (`GIT_ALLOW_PROTOCOL`), so a URL git
    /// reads differently than we did cannot open an unchecked connection.
    pub(super) protocol: &'static str,
    /// `-c` settings that fix the connection to the validated addresses.
    pub(super) config: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Endpoint {
    /// Path or `file://`: no network.
    Local,
    Http {
        tls: bool,
        host: String,
        port: u16,
    },
    Ssh {
        host: String,
        port: Option<u16>,
    },
}

/// A classified `repo_url` plus everything needed to connect to it.
#[derive(Debug)]
pub(super) struct Remote<'a> {
    url: Cow<'a, str>,
    endpoint: Endpoint,
    auth: Option<&'a GitAuth>,
    guard: &'a RemoteGuard,
}

impl<'a> Remote<'a> {
    pub(super) fn parse(
        repo_url: &'a str,
        auth: Option<&'a GitAuth>,
        guard: &'a RemoteGuard,
    ) -> Result<Self, HarnessError> {
        let (url, endpoint) = classify(repo_url).map_err(|reason| ws_err(reason, false))?;
        Ok(Self {
            url,
            endpoint,
            auth,
            guard,
        })
    }

    /// The URL to hand to git: network URLs are re-serialized so git reads
    /// the same host that was checked.
    pub(super) fn url(&self) -> &str {
        &self.url
    }

    pub(super) fn auth(&self) -> Option<&'a GitAuth> {
        self.auth
    }

    /// Resolves the host now. Call once per git invocation.
    pub(super) async fn pin(&self) -> Result<Pinned, PinError> {
        match &self.endpoint {
            Endpoint::Local => Ok(Pinned {
                protocol: "file",
                config: Vec::new(),
            }),
            Endpoint::Http { tls, host, port } => {
                let ips = self.guard.validated_ips(host, *port).await?;
                // An empty proxy setting disables proxying, which would
                // otherwise resolve the name somewhere else.
                let mut config = vec!["http.proxy=".to_owned()];
                if host.parse::<IpAddr>().is_err() {
                    require_curlopt_resolve().await?;
                    let addresses: Vec<String> = ips
                        .iter()
                        .map(|ip| match ip {
                            IpAddr::V4(v4) => v4.to_string(),
                            IpAddr::V6(v6) => format!("[{v6}]"),
                        })
                        .collect();
                    config.push(format!(
                        "http.curloptResolve={host}:{port}:{}",
                        addresses.join(",")
                    ));
                }
                Ok(Pinned {
                    protocol: if *tls { "https" } else { "http" },
                    config,
                })
            }
            Endpoint::Ssh { host, port } => {
                let effective = port.unwrap_or(SSH_PORT);
                let ips = self.guard.validated_ips(host, effective).await?;
                let Some(ip) = ips.first() else {
                    return Err(PinError::Unresolved(format!(
                        "could not resolve host `{host}`: no addresses"
                    )));
                };
                // Host keys stay filed under the name, as ssh writes them.
                let alias = if effective == SSH_PORT {
                    Cow::Borrowed(host.as_str())
                } else {
                    Cow::Owned(format!("[{host}]:{effective}"))
                };
                // Command-line options beat every ssh_config rewrite.
                // `classify` limits `host` to shell-safe characters.
                // OpenSSH expands `~` from the passwd entry rather than
                // `$HOME`, and `IdentitiesOnly=yes` only suppresses agent
                // keys — `IdentityFile=none` and `UserKnownHostsFile=/dev/null`
                // stop `ssh` from using the worker account's `~/.ssh/id_*`
                // keys or personal `known_hosts` (only system-configured
                // `GlobalKnownHostsFile` remains trusted).
                let ssh = format!(
                    "core.sshCommand=ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes \
                     -o IdentityAgent=none -o IdentityFile=none -o UserKnownHostsFile=/dev/null \
                     -o StrictHostKeyChecking=yes \
                     -o HostName={ip} -o HostKeyAlias='{alias}' \
                     -o CanonicalizeHostname=no -o ControlPath=none"
                );
                Ok(Pinned {
                    protocol: "ssh",
                    config: vec![ssh],
                })
            }
        }
    }
}

/// Mirrors git's own URL classification, rejecting every form in which git
/// could pick a different host than the one extracted here.
fn classify(raw: &str) -> Result<(Cow<'_, str>, Endpoint), &'static str> {
    if raw
        .split_once("::")
        .is_some_and(|(helper, _)| is_url_scheme(helper))
    {
        return Err("repo_url remote-helper syntax (`transport::address`) is not supported");
    }
    if let Some((scheme, _)) = raw.split_once("://")
        && is_url_scheme(scheme)
    {
        return match scheme.to_ascii_lowercase().as_str() {
            "file" => Ok((Cow::Borrowed(raw), Endpoint::Local)),
            "https" => classify_http(raw, true),
            "http" => classify_http(raw, false),
            "ssh" => classify_ssh(raw),
            _ => Err("unsupported repo_url scheme (allowed: https, ssh)"),
        };
    }
    // git: a colon before the first slash means scp-like ssh, else a path.
    match raw.split_once(':') {
        Some((before, _)) if !before.contains('/') => classify_scp(raw),
        Some(_) | None => Ok((Cow::Borrowed(raw), Endpoint::Local)),
    }
}

fn is_url_scheme(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

/// Characters allowed in a host or ssh user name. Excludes `%` (git decodes
/// ssh URLs), shell metacharacters and a leading `-`.
fn is_plain_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Lower-cased host name without its root dot.
fn host_name(raw: &str) -> Result<String, &'static str> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if is_plain_name(name) && !name.ends_with('.') {
        Ok(name.to_ascii_lowercase())
    } else {
        Err("repo_url host is not a valid host name")
    }
}

fn url_host(url: &url::Url) -> Result<String, &'static str> {
    match url.host() {
        Some(url::Host::Domain(name)) => host_name(name),
        Some(url::Host::Ipv4(ip)) => Ok(ip.to_string()),
        Some(url::Host::Ipv6(ip)) => Ok(ip.to_string()),
        None => Err("repo_url must include a host"),
    }
}

fn classify_http(raw: &str, tls: bool) -> Result<(Cow<'_, str>, Endpoint), &'static str> {
    let mut url = url::Url::parse(raw).map_err(|_| "repo_url is not a valid URL")?;
    let host = url_host(&url)?;
    if url.host_str().is_some_and(|h| h.ends_with('.')) {
        url.set_host(Some(&host))
            .map_err(|_| "repo_url host is not a valid host name")?;
    }
    let port = url
        .port_or_known_default()
        .ok_or("repo_url has no usable port")?;
    Ok((Cow::Owned(url.into()), Endpoint::Http { tls, host, port }))
}

fn classify_ssh(raw: &str) -> Result<(Cow<'_, str>, Endpoint), &'static str> {
    let url = url::Url::parse(raw).map_err(|_| "repo_url is not a valid URL")?;
    if url.password().is_some() || !(url.username().is_empty() || is_plain_name(url.username())) {
        return Err("repo_url ssh user is not allowed");
    }
    let host = url_host(&url)?;
    let port = url.port();
    Ok((Cow::Owned(url.into()), Endpoint::Ssh { host, port }))
}

/// `[user@]host:path`, with an IPv6 host in brackets.
fn classify_scp(raw: &str) -> Result<(Cow<'_, str>, Endpoint), &'static str> {
    const INVALID: &str = "repo_url is not a valid scp-like ssh remote";
    let (user, rest) = match raw.split_once('@') {
        Some((user, rest)) if !user.contains(':') => (Some(user), rest),
        Some(_) | None => (None, raw),
    };
    if user.is_some_and(|u| !is_plain_name(u)) {
        return Err(INVALID);
    }
    let (host, path) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (ip, path) = bracketed.split_once("]:").ok_or(INVALID)?;
        let ip: Ipv6Addr = ip.parse().map_err(|_| INVALID)?;
        (ip.to_string(), path)
    } else {
        let (host, path) = rest.split_once(':').ok_or(INVALID)?;
        (host_name(host)?, path)
    };
    // git takes the host from after any `@[`, wherever it appears.
    if path.contains("@[") {
        return Err(INVALID);
    }
    Ok((Cow::Borrowed(raw), Endpoint::Ssh { host, port: None }))
}

async fn require_curlopt_resolve() -> Result<(), PinError> {
    static VERSION: OnceCell<(u32, u32)> = OnceCell::const_new();
    let version = VERSION
        .get_or_try_init(git_version)
        .await
        .map_err(|()| PinError::Refused("cannot determine the git version".to_owned()))?;
    if *version >= CURLOPT_RESOLVE_SINCE {
        Ok(())
    } else {
        Err(PinError::Refused(
            "git 2.37 or newer is required to pin HTTP(S) connections; upgrade git on the worker"
                .to_owned(),
        ))
    }
}

async fn git_version() -> Result<(u32, u32), ()> {
    let output = Command::new("git")
        .arg("version")
        .env_clear()
        .env("PATH", GIT_PATH)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|_| ())?;
    let text = String::from_utf8(output.stdout).map_err(|_| ())?;
    let mut parts = text.split_whitespace().nth(2).ok_or(())?.split('.');
    let mut number = || parts.next().and_then(|p| p.parse().ok()).ok_or(());
    Ok((number()?, number()?))
}

#[cfg(test)]
#[path = "remote_tests.rs"]
pub(super) mod tests;
