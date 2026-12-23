//! Validation of the repository URL and commit a run is submitted with.

use super::requests::ValidationError;
use factory_core::ids::CommitSha;
use url::Url;

pub const MAX_REPO_URL_BYTES: usize = 2048;

/// IPv4 ranges that must never be a repository host: loopback, private,
/// link-local (incl. cloud metadata 169.254.169.254), documentation,
/// broadcast, multicast, `0.0.0.0/8` (routes locally on Linux, so broader
/// than `is_unspecified()` which only matches `0.0.0.0`), and CGNAT
/// shared address space `100.64.0.0/10` (RFC 6598 — EKS, Tailscale,
/// Alibaba metadata `100.100.100.200`).
fn is_blocked_v4(ip: std::net::Ipv4Addr) -> bool {
    let [first, second, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || first == 0
        || (first == 100 && (64..=127).contains(&second))
}

/// Loopback/internal hostnames that are never IP literals but always
/// resolve locally: `localhost`, `*.localhost`, `*.local`, `*.internal`,
/// `*.localdomain` (case-insensitive, trailing `.` stripped —
/// `localhost.` is `localhost`).
fn is_blocked_hostname(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    normalized == "localhost"
        || normalized == "local"
        || normalized == "internal"
        || normalized == "localdomain"
        || normalized.ends_with(".localhost")
        || (normalized.contains('.')
            && normalized
                .rsplit('.')
                .next()
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case("local")))
        || normalized.ends_with(".internal")
        || normalized.ends_with(".localdomain")
}

/// True for non-canonical IPv4 host forms that resolvers/`inet_aton` still
/// interpret as IP addresses but `IpAddr` parsing (and WHATWG `Url` for
/// non-special schemes such as `ssh://`) does not normalize: a bare
/// decimal/hex integer (`2130706433`, `0x7f000001`), 1–3 dotted parts
/// (`127.1`), octal parts (`0177.0.0.1`), `0x` dotted parts, or parts
/// with leading zeros / out-of-range values. Canonical dotted-decimal
/// (`127.0.0.1`) returns `false` and is judged by the IP-literal check.
fn is_noncanonical_ipv4_form(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.contains(':') {
        return false;
    }
    let mut parts = 0usize;
    let mut canonical = true;
    for part in host.split('.') {
        parts += 1;
        if part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return false;
            }
            canonical = false;
            continue;
        }
        if !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            canonical = false;
        }
        if part.parse::<u32>().map_or(true, |v| v > 255) {
            canonical = false;
        }
    }
    // Any all-numeric dotted form that is not canonical dotted-decimal is
    // rejected outright (fail-closed): public values need no such encoding.
    !(parts == 4 && canonical)
}

/// True for hosts that must never be a repository host: blocked hostnames
/// (`localhost`/`*.local`/`*.internal`), non-canonical IPv4 forms, and IP
/// literals that are loopback, private, link-local (incl. cloud metadata
/// 169.254.169.254), multicast, unspecified, broadcast, documentation,
/// `0.0.0.0/8`, CGNAT `100.64.0.0/10`, and IPv6 ULA / site-local /
/// documentation ranges — including IPv4-mapped (`::ffff:a.b.c.d`) and
/// IPv4-compatible (`::a.b.c.d`) IPv6 forms of blocked IPv4 addresses.
fn is_blocked_ip_literal(host: &str) -> bool {
    // Url::host_str() keeps IPv6 brackets (`[::1]`), which IpAddr
    // cannot parse; strip them so the check actually runs.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if is_blocked_hostname(host) || is_noncanonical_ipv4_form(host) {
        return true;
    }
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => is_blocked_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_unicast_link_local() {
                return true;
            }
            // Apply the full IPv4 policy to mapped/compatible forms.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_v4(v4);
            }
            if let Some(v4) = v6.to_ipv4() {
                return is_blocked_v4(v4);
            }
            let [seg0, seg1, ..] = v6.segments();
            // Documentation 2001:db8::/32, ULA fc00::/7, site-local fec0::/10.
            (seg0 == 0x2001 && seg1 == 0x0db8)
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfec0
        }
    }
}

/// Validates `repo_url` against option injection, control characters, embedded HTTPS credentials,
/// and (unless `allow_local_repos` is enabled) remote scheme allowlisting.
///
/// # Errors
///
/// Returns [`ValidationError::Invalid`] if the URL is empty or oversized, starts with `-`,
/// contains whitespace/control characters, uses an unsupported scheme, embeds credentials or
/// lacks a host for `https`/`ssh`, or is neither a valid scp-like remote nor (when
/// `allow_local_repos` is enabled) a local path.
pub fn validate_repo_url(repo_url: &str, allow_local_repos: bool) -> Result<(), ValidationError> {
    if repo_url.is_empty() || repo_url.len() > MAX_REPO_URL_BYTES {
        return Err(ValidationError::Invalid(format!(
            "repo_url must be 1..={MAX_REPO_URL_BYTES} bytes"
        )));
    }
    if repo_url.starts_with('-') {
        return Err(ValidationError::Invalid(
            "repo_url must not start with '-'".to_owned(),
        ));
    }
    if repo_url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ValidationError::Invalid(
            "repo_url must not contain whitespace or control characters".to_owned(),
        ));
    }

    if let Ok(parsed) = Url::parse(repo_url) {
        match parsed.scheme() {
            "https" => {
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return Err(ValidationError::Invalid(
                        "https repo_url must not embed userinfo credentials".to_owned(),
                    ));
                }
                let Some(host) = parsed.host_str() else {
                    return Err(ValidationError::Invalid(
                        "https repo_url must include a host".to_owned(),
                    ));
                };
                if host.starts_with('-') || is_blocked_ip_literal(host) {
                    return Err(ValidationError::Invalid(
                        "https repo_url host is not allowed".to_owned(),
                    ));
                }
                return Ok(());
            }
            "ssh" => {
                if parsed.password().is_some() {
                    return Err(ValidationError::Invalid(
                        "ssh repo_url must not embed a password".to_owned(),
                    ));
                }
                let Some(host) = parsed.host_str() else {
                    return Err(ValidationError::Invalid(
                        "ssh repo_url must include a host".to_owned(),
                    ));
                };
                if parsed.username().starts_with('-')
                    || host.starts_with('-')
                    || is_blocked_ip_literal(host)
                {
                    return Err(ValidationError::Invalid(
                        "ssh repo_url user/host is not allowed".to_owned(),
                    ));
                }
                return Ok(());
            }
            "file" if allow_local_repos => return Ok(()),
            scheme => {
                return Err(ValidationError::Invalid(format!(
                    "unsupported repo_url scheme `{scheme}` (allowed: https, ssh)"
                )));
            }
        }
    }

    if is_valid_scp_ssh_remote(repo_url) {
        return Ok(());
    }

    if allow_local_repos {
        return Ok(());
    }

    Err(ValidationError::Invalid(
        "repo_url must be an https://, ssh://, or scp-like git@host:path remote".to_owned(),
    ))
}

fn is_valid_scp_ssh_remote(raw: &str) -> bool {
    let Some((user_host, path)) = raw.split_once(':') else {
        return false;
    };
    let Some((user, host)) = user_host.split_once('@') else {
        return false;
    };
    if user.is_empty() || host.is_empty() || path.is_empty() || path.starts_with('/') {
        return false;
    }
    if path.contains("..") {
        return false;
    }
    let valid_user = !user.starts_with('-')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let valid_host = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && !host.starts_with('-')
        && !host.starts_with('.')
        && !is_blocked_ip_literal(host);
    let valid_path = path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'));
    valid_user && valid_host && valid_path
}

/// Validates `base_commit_sha` as a 40/64-char hex commit ID. Refs are
/// rejected: they can move after a plan is approved (clients resolve them).
///
/// # Errors
///
/// Returns [`ValidationError::Invalid`] for anything but a full hex SHA.
pub fn validate_base_commit_sha(commit: &str) -> Result<CommitSha, ValidationError> {
    CommitSha::parse(&commit.to_ascii_lowercase()).map_err(|_| {
        ValidationError::Invalid("base_commit_sha must be a full 40/64-char hex SHA".to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::{is_blocked_ip_literal, validate_repo_url};

    #[test]
    fn bracketed_ipv6_literals_are_blocked() {
        // Url::host_str() wraps IPv6 in brackets; the SSRF check must
        // strip them or `[::1]` parses as no IP at all and slips through.
        assert!(is_blocked_ip_literal("[::1]"));
        assert!(is_blocked_ip_literal("[::ffff:127.0.0.1]"));
        assert!(is_blocked_ip_literal("[fe80::1]"));
        assert!(!is_blocked_ip_literal("[2606:4700:4700::1111]"));
        assert!(validate_repo_url("https://[::1]/o/r.git", false).is_err());
    }

    #[test]
    fn loopback_and_internal_hostnames_are_blocked() {
        for url in [
            "https://localhost/o/r.git",
            "https://LOCALHOST./o/r.git",
            "https://x.localhost/o/r.git",
            "https://foo.local/o/r.git",
            "https://foo.internal/o/r.git",
            "ssh://git@localhost/o/r.git",
            "ssh://git@x.localhost/o/r.git",
            "git@localhost:o/r.git",
            "git@foo.local:o/r.git",
            "git@foo.internal:o/r.git",
            "git@LOCALHOST:o/r.git",
        ] {
            assert!(
                validate_repo_url(url, false).is_err(),
                "{url} must be rejected"
            );
        }
        assert!(validate_repo_url("https://github.com/o/r.git", false).is_ok());
        assert!(validate_repo_url("git@github.com:o/r.git", false).is_ok());
    }

    #[test]
    fn noncanonical_ipv4_forms_are_blocked_on_ssh_and_scp() {
        for url in [
            "ssh://git@2130706433/r.git",
            "ssh://git@0x7f000001/r.git",
            "ssh://git@0177.0.0.1/r.git",
            "ssh://git@127.1/r.git",
            "ssh://git@0x7f.0.0.1/r.git",
            "ssh://git@017700000001/r.git",
            "git@2130706433:o/r.git",
            "git@0x7f000001:o/r.git",
            "git@0177.0.0.1:o/r.git",
            "https://2130706433/o/r.git",
        ] {
            assert!(
                validate_repo_url(url, false).is_err(),
                "{url} must be rejected"
            );
        }
        // Canonical public IPs remain allowed.
        assert!(validate_repo_url("ssh://git@8.8.8.8/r.git", false).is_ok());
        assert!(validate_repo_url("git@8.8.8.8:o/r.git", false).is_ok());
    }

    #[test]
    fn extended_ip_ranges_and_mapped_forms_are_blocked() {
        for url in [
            "https://100.64.0.1/o/r.git",
            "https://100.100.100.200/o/r.git",
            "https://100.127.255.255/o/r.git",
            "https://0.0.0.1/o/r.git",
            "https://0.1.2.3/o/r.git",
            "https://255.255.255.255/o/r.git",
            "https://224.0.0.1/o/r.git",
            "https://[::ffff:0.0.0.0]/o/r.git",
            "https://[::ffff:255.255.255.255]/o/r.git",
            "https://[::ffff:100.64.0.1]/o/r.git",
            "https://[::127.0.0.1]/o/r.git",
            "https://[::ffff:127.0.0.1]/o/r.git",
            "https://[2001:db8::1]/o/r.git",
        ] {
            assert!(
                validate_repo_url(url, false).is_err(),
                "{url} must be rejected"
            );
        }
        // Just outside CGNAT / 0.0.0.0/8 remains allowed.
        for url in [
            "https://100.63.255.255/o/r.git",
            "https://100.128.0.1/o/r.git",
            "https://8.8.8.8/o/r.git",
            "https://[::ffff:8.8.8.8]/o/r.git",
            "https://[::8.8.8.8]/o/r.git",
        ] {
            assert!(
                validate_repo_url(url, false).is_ok(),
                "{url} must be allowed"
            );
        }
    }
}
