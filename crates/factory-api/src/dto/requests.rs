use factory_core::model::{ApprovalDecision, CostUsd, CreateRunRequest, RunLimits};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

use super::workflows::resolve_run_workflow_source;

pub const MAX_PROMPT_BYTES: usize = 64 * 1024;
pub const MAX_WORKFLOW_YAML_BYTES: usize = 64 * 1024;
pub const MAX_WORKFLOW_NAME_BYTES: usize = 128;
pub const MAX_REPO_URL_BYTES: usize = 2048;
pub const MAX_VERIFY_ARGS: usize = 64;
pub const MAX_VERIFY_ARG_BYTES: usize = 1024;
pub const MAX_FEEDBACK_BYTES: usize = 16 * 1024;
pub const MAX_RUNS_LIST_LIMIT: u32 = 200;
pub const DEFAULT_RUNS_LIST_LIMIT: u32 = 50;
pub const MAX_EVENTS_LIST_LIMIT: u32 = 500;
pub const DEFAULT_EVENTS_LIST_LIMIT: u32 = 100;

/// Rejects NUL bytes in a string destined for Postgres: text columns reject
/// `\0` with SQLSTATE `22021`, which would otherwise surface as HTTP `500`.
/// Returns `422` via [`ValidationError`] instead.
pub(crate) fn reject_nul(value: &str, field: &str) -> Result<(), ValidationError> {
    if value.contains('\0') {
        return Err(ValidationError::Invalid(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(())
}

/// Validation errors returned as `422 Unprocessable Entity`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
}

/// Request body for `POST /v1/workflows/validate`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateWorkflowApiRequest {
    pub workflow_yaml: String,
}

/// Optional per-run budget overrides on `POST /v1/runs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunLimitsApiDto {
    pub max_transitions: Option<u32>,
    pub max_agent_invocations: Option<u32>,
    pub max_repair_iterations: Option<u32>,
    pub max_cost_micros_usd: Option<i64>,
    pub max_active_seconds: Option<u64>,
    pub max_wall_clock_seconds: Option<u64>,
}

/// Request body for `POST /v1/runs`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRunApiRequest {
    pub repo_url: String,
    pub base_commit_sha: String,
    pub prompt: String,
    /// Saved workflow ID (mutually exclusive with `workflow_name` + `workflow_yaml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<Uuid>,
    /// Optional revision number when `workflow_id` is set (defaults to latest revision).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_revision: Option<u32>,
    /// Inline workflow name (optional when `workflow_yaml` is set; derived from the YAML
    /// `name:` field when omitted, must match it when supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_name: Option<String>,
    /// Inline workflow definition YAML (required when `workflow_id` is unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_yaml: Option<String>,
    /// Tenant LLM provider connections for an **inline** run (issue #52).
    /// Rejected on saved-workflow runs; validated same-tenant, ≤1 per kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub llm_provider_ids: Vec<Uuid>,
    /// Tenant MCP servers for an **inline** run (admin-gated in store).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_server_ids: Vec<Uuid>,
    #[serde(default)]
    pub verify_command: Vec<String>,
    #[serde(default)]
    pub limits: Option<RunLimitsApiDto>,
}

impl CreateRunApiRequest {
    /// Converts this wire request into a validated domain request.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::Invalid`] if `repo_url` or `base_commit_sha` fail their
    /// validators, if `prompt` or `workflow_yaml` are empty or oversized, if a supplied
    /// `workflow_name` is empty, oversized, or does not match the YAML `name:` field
    /// (when omitted it is derived from it), if the workflow YAML fails DSL
    /// parsing/validation, if any `verify_command` argument is empty or oversized, or if
    /// any supplied run limit is out of range.
    pub fn into_domain(self, allow_local_repos: bool) -> Result<CreateRunRequest, ValidationError> {
        validate_repo_url(&self.repo_url, allow_local_repos)?;
        validate_base_commit_sha(&self.base_commit_sha)?;

        reject_nul(&self.prompt, "prompt")?;
        if self.prompt.trim().is_empty() {
            return Err(ValidationError::Invalid(
                "prompt must not be empty".to_owned(),
            ));
        }
        if self.prompt.len() > MAX_PROMPT_BYTES {
            return Err(ValidationError::Invalid(format!(
                "prompt exceeds max size of {MAX_PROMPT_BYTES} bytes"
            )));
        }

        let workflow = resolve_run_workflow_source(
            self.workflow_id,
            self.workflow_revision,
            self.workflow_name,
            self.workflow_yaml,
        )?;

        if self.verify_command.len() > MAX_VERIFY_ARGS {
            return Err(ValidationError::Invalid(format!(
                "verify_command exceeds max {MAX_VERIFY_ARGS} arguments"
            )));
        }
        for arg in &self.verify_command {
            if arg.is_empty() || arg.len() > MAX_VERIFY_ARG_BYTES || arg.contains('\0') {
                return Err(ValidationError::Invalid(format!(
                    "verify_command argument must be 1..={MAX_VERIFY_ARG_BYTES} non-NUL bytes"
                )));
            }
        }

        let limits = resolve_limits(self.limits)?;

        Ok(CreateRunRequest {
            workflow,
            repo_url: self.repo_url,
            base_commit_sha: self.base_commit_sha,
            prompt: self.prompt,
            verify_command: self.verify_command,
            limits,
        })
    }
}

fn resolve_limits(dto: Option<RunLimitsApiDto>) -> Result<RunLimits, ValidationError> {
    let defaults = RunLimits::default();
    let Some(overrides) = dto else {
        return Ok(defaults);
    };

    let max_transitions = overrides
        .max_transitions
        .unwrap_or_else(|| defaults.max_transitions());
    let max_agent_invocations = overrides
        .max_agent_invocations
        .unwrap_or_else(|| defaults.max_agent_invocations());
    let max_repair_iterations = overrides
        .max_repair_iterations
        .unwrap_or_else(|| defaults.max_repair_iterations());
    let max_cost_usd = match overrides.max_cost_micros_usd {
        Some(micros) => CostUsd::try_from_micros(micros).map_err(|err| {
            ValidationError::Invalid(format!("limits.max_cost_micros_usd: {err}"))
        })?,
        None => defaults.max_cost_usd(),
    };
    let max_active_seconds = overrides
        .max_active_seconds
        .unwrap_or_else(|| defaults.max_active_seconds());
    let max_wall_clock_seconds = overrides
        .max_wall_clock_seconds
        .unwrap_or_else(|| defaults.max_wall_clock_seconds());

    if max_transitions == 0 || max_transitions > RunLimits::MAX_TRANSITIONS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_transitions must be in 1..={}",
            RunLimits::MAX_TRANSITIONS_CAP
        )));
    }
    if max_agent_invocations == 0 || max_agent_invocations > RunLimits::MAX_AGENT_INVOCATIONS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_agent_invocations must be in 1..={}",
            RunLimits::MAX_AGENT_INVOCATIONS_CAP
        )));
    }
    if max_repair_iterations > RunLimits::MAX_REPAIR_ITERATIONS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_repair_iterations must be in 0..={}",
            RunLimits::MAX_REPAIR_ITERATIONS_CAP
        )));
    }
    if max_cost_usd.is_zero() || max_cost_usd > RunLimits::MAX_COST_USD_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_cost_micros_usd must be in 1..={}",
            RunLimits::MAX_COST_USD_CAP.as_micros()
        )));
    }
    if max_active_seconds == 0 || max_active_seconds > RunLimits::MAX_ACTIVE_SECONDS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_active_seconds must be in 1..={}",
            RunLimits::MAX_ACTIVE_SECONDS_CAP
        )));
    }
    if max_wall_clock_seconds == 0 || max_wall_clock_seconds > RunLimits::MAX_WALL_CLOCK_SECONDS_CAP
    {
        return Err(ValidationError::Invalid(format!(
            "limits.max_wall_clock_seconds must be in 1..={}",
            RunLimits::MAX_WALL_CLOCK_SECONDS_CAP
        )));
    }

    RunLimits::new(
        max_transitions,
        max_agent_invocations,
        max_repair_iterations,
        max_cost_usd,
        max_active_seconds,
        max_wall_clock_seconds,
    )
    .map_err(|err| ValidationError::Invalid(err.to_string()))
}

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

/// Validates `base_commit_sha` as a 40/64-char ASCII hex SHA or a safe `refs/...` name.
///
/// # Errors
///
/// Returns [`ValidationError::Invalid`] if the value is empty, longer than 256 bytes, starts
/// with `-`, is neither a 40/64-char hex SHA nor a `refs/...` name, or the ref contains `..`,
/// `//`, a leading/trailing `/`, a trailing `.`, or disallowed characters.
pub fn validate_base_commit_sha(commit: &str) -> Result<(), ValidationError> {
    if commit.is_empty() || commit.len() > 256 || commit.starts_with('-') {
        return Err(ValidationError::Invalid(
            "base_commit_sha must be a 40/64-char hex SHA or a valid refs/... ref".to_owned(),
        ));
    }

    let is_hex_sha =
        (commit.len() == 40 || commit.len() == 64) && commit.bytes().all(|b| b.is_ascii_hexdigit());
    if is_hex_sha {
        return Ok(());
    }

    if let Some(rest) = commit.strip_prefix("refs/") {
        if rest.is_empty()
            || rest.contains("..")
            || rest.starts_with('/')
            || rest.ends_with('/')
            || rest.ends_with('.')
            || rest.contains("//")
        {
            return Err(ValidationError::Invalid(
                "invalid git ref in base_commit_sha".to_owned(),
            ));
        }
        let valid_chars = rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'));
        if valid_chars {
            return Ok(());
        }
    }

    Err(ValidationError::Invalid(
        "base_commit_sha must be a 40/64-char hex SHA or a safe refs/... ref".to_owned(),
    ))
}

/// Request body for `POST /v1/runs/{run_id}/approvals/decision`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum DecideApprovalApiRequest {
    Approve {
        #[serde(default)]
        comment: Option<String>,
    },
    Reject {
        feedback: String,
    },
}

impl TryFrom<DecideApprovalApiRequest> for ApprovalDecision {
    type Error = ValidationError;

    fn try_from(value: DecideApprovalApiRequest) -> Result<Self, Self::Error> {
        match value {
            DecideApprovalApiRequest::Approve { comment } => {
                if let Some(c) = &comment {
                    reject_nul(c, "comment")?;
                }
                if let Some(ref c) = comment
                    && c.len() > MAX_FEEDBACK_BYTES
                {
                    return Err(ValidationError::Invalid(format!(
                        "comment exceeds max size of {MAX_FEEDBACK_BYTES} bytes"
                    )));
                }
                Ok(Self::Approve { comment })
            }
            DecideApprovalApiRequest::Reject { feedback } => {
                reject_nul(&feedback, "feedback")?;
                if feedback.trim().is_empty() {
                    return Err(ValidationError::Invalid(
                        "feedback must not be empty when rejecting".to_owned(),
                    ));
                }
                if feedback.len() > MAX_FEEDBACK_BYTES {
                    return Err(ValidationError::Invalid(format!(
                        "feedback exceeds max size of {MAX_FEEDBACK_BYTES} bytes"
                    )));
                }
                Ok(Self::Reject { feedback })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DecideApprovalApiRequest, ValidationError, is_blocked_ip_literal, reject_nul,
        validate_repo_url,
    };
    use factory_core::model::ApprovalDecision;

    #[test]
    fn nul_bytes_are_rejected_as_validation_errors() {
        assert!(reject_nul("clean", "prompt").is_ok());
        assert_eq!(
            reject_nul("bad\0prompt", "prompt"),
            Err(ValidationError::Invalid(
                "prompt must not contain NUL bytes".to_owned()
            ))
        );
        assert!(matches!(
            ApprovalDecision::try_from(DecideApprovalApiRequest::Reject {
                feedback: "bad\0feedback".to_owned(),
            }),
            Err(ValidationError::Invalid(_))
        ));
        assert!(matches!(
            ApprovalDecision::try_from(DecideApprovalApiRequest::Approve {
                comment: Some("bad\0comment".to_owned()),
            }),
            Err(ValidationError::Invalid(_))
        ));
    }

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
