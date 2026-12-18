//! Forge-neutral brokered access (issue #11): the sandboxed agent never sees
//! a forge token. The worker resolves the forge from `repo_url` against an
//! operator allowlist (fail-closed on unknown hosts), mints/uses a
//! repo-scoped token host-side only, and creates PRs (GitHub) / MRs
//! (GitLab) through this port.
//!
//! Token minting itself (GitHub App installation tokens, GitLab project
//! access tokens) is operator configuration: the worker is given an
//! already-scoped, short-lived token per host via environment
//! (`FACTORY_FORGE_TOKEN_<HOST>` only; there is no cross-host fallback,
//! so one forge token is never sent to another forge). Classic PATs and
//! broad SSH keys must not be used in production; see README. Tokens are
//! never placed in URLs, argv, DB rows, events, or artifacts, and are
//! scrubbed from captured output by [`scrub_secret`].

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use std::fmt;
use thiserror::Error;

/// GitHub vs GitLab adapter selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeKind {
    GitHub,
    GitLab,
}

/// Operator allowlist entry: one forge host and its API base URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeHost {
    pub host: String,
    pub kind: ForgeKind,
    pub api_base: String,
}

/// Operator forge allowlist. Unknown/unconfigured hosts fail closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForgeConfig {
    hosts: Vec<ForgeHost>,
}

impl ForgeConfig {
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidApiBase`] when an entry is malformed.
    pub fn new(hosts: Vec<ForgeHost>) -> Result<Self, ForgeError> {
        for h in &hosts {
            let parsed = url::Url::parse(&h.api_base).map_err(|_| ForgeError::InvalidApiBase)?;
            // Operator-trusted config (env, not user input): https only,
            // except loopback http for local dev/test servers.
            let loopback = matches!(
                parsed.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
            );
            let scheme_ok = parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback);
            if !scheme_ok || parsed.host_str().is_none() {
                return Err(ForgeError::InvalidApiBase);
            }
        }
        Ok(Self { hosts })
    }

    /// Defaults for the public forges only; enterprise/self-managed hosts
    /// must be added explicitly by the operator.
    #[must_use]
    pub fn with_public_defaults() -> Self {
        let hosts = vec![
            ForgeHost {
                host: "github.com".to_owned(),
                kind: ForgeKind::GitHub,
                api_base: "https://api.github.com".to_owned(),
            },
            ForgeHost {
                host: "gitlab.com".to_owned(),
                kind: ForgeKind::GitLab,
                api_base: "https://gitlab.com/api/v4".to_owned(),
            },
        ];
        // Entries above are valid by construction.
        Self { hosts }
    }

    /// Configured hosts, in allowlist order.
    #[must_use]
    pub fn hosts(&self) -> &[ForgeHost] {
        &self.hosts
    }

    /// Public defaults merged with operator hosts; an operator entry
    /// replaces a default with the same host.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidApiBase`] when an entry is malformed.
    pub fn with_defaults_plus(extra: Vec<ForgeHost>) -> Result<Self, ForgeError> {
        let mut hosts = Self::with_public_defaults().hosts;
        for host in extra {
            if let Some(slot) = hosts.iter_mut().find(|h| h.host == host.host) {
                *slot = host;
            } else {
                hosts.push(host);
            }
        }
        Self::new(hosts)
    }

    /// Resolve `repo_url` to a forge target, failing closed on embedded
    /// credentials, non-HTTPS schemes, and unconfigured hosts.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnsupportedRepo`] for non-HTTPS remotes,
    /// [`ForgeError::EmbeddedCredentials`] when userinfo is present,
    /// [`ForgeError::UnconfiguredHost`] for hosts outside the allowlist,
    /// and [`ForgeError::InvalidProject`] for malformed project paths.
    pub fn resolve(&self, repo_url: &str) -> Result<ForgeTarget, ForgeError> {
        let parsed = url::Url::parse(repo_url).map_err(|_| ForgeError::UnsupportedRepo)?;
        if parsed.scheme() != "https" {
            return Err(ForgeError::UnsupportedRepo);
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ForgeError::EmbeddedCredentials);
        }
        let host = parsed
            .host_str()
            .ok_or(ForgeError::UnsupportedRepo)?
            .to_ascii_lowercase();
        let entry = self
            .hosts
            .iter()
            .find(|h| h.host == host)
            .ok_or_else(|| ForgeError::UnconfiguredHost { host: host.clone() })?;
        let mut segments: Vec<&str> = parsed
            .path_segments()
            .ok_or(ForgeError::InvalidProject)?
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(last) = segments.last_mut() {
            *last = last.strip_suffix(".git").unwrap_or(last);
        }
        if segments.len() < 2
            || (entry.kind == ForgeKind::GitHub && segments.len() != 2)
            || segments.iter().any(|s| !is_valid_project_segment(s))
        {
            return Err(ForgeError::InvalidProject);
        }
        Ok(ForgeTarget {
            kind: entry.kind,
            host,
            api_base: entry.api_base.trim_end_matches('/').to_owned(),
            project: segments.join("/"),
        })
    }
}

fn is_valid_project_segment(s: &str) -> bool {
    // Url::parse normalizes paths, so `...git` arrives here as `..`
    // after the `.git` strip; `.`/`..` must never be a project segment.
    !s.is_empty() && s != "." && s != ".."
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Resolved forge identity for one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeTarget {
    pub kind: ForgeKind,
    pub host: String,
    pub api_base: String,
    /// `owner/repo` (GitHub) or `group/sub/project` (GitLab).
    pub project: String,
}

impl ForgeTarget {
    /// Username git expects alongside the token for HTTPS auth.
    #[must_use]
    pub const fn git_username(&self) -> &'static str {
        match self.kind {
            ForgeKind::GitHub => "x-access-token",
            ForgeKind::GitLab => "oauth2",
        }
    }

    /// GitLab URL-encoded full project path (`%2F`-joined).
    #[must_use]
    pub fn encoded_project(&self) -> String {
        self.project.replace('/', "%2F")
    }

    fn owner(&self) -> &str {
        self.project.split('/').next().unwrap_or_default()
    }
}

/// Repo-scoped forge credential. Lives only in the worker process; never
/// in URLs, argv, DB rows, events, or artifacts.
#[derive(Clone)]
pub struct ForgeToken(SecretString);

impl ForgeToken {
    #[must_use]
    pub fn new(token: String) -> Self {
        Self(SecretString::new(token.into()))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for ForgeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ForgeToken(<redacted>)")
    }
}

/// Bounded inputs for a host-side change-request (PR/MR) creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestInput {
    pub head_branch: String,
    pub base_branch: String,
    pub title: String,
    pub body: String,
}

impl ChangeRequestInput {
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidBranch`], [`ForgeError::InvalidTitle`],
    /// or [`ForgeError::InvalidBody`] when bounds are violated.
    pub fn new(
        head_branch: String,
        base_branch: String,
        title: String,
        body: String,
    ) -> Result<Self, ForgeError> {
        for branch in [&head_branch, &base_branch] {
            if !is_valid_branch(branch) {
                return Err(ForgeError::InvalidBranch);
            }
        }
        if title.is_empty() || title.chars().count() > 200 {
            return Err(ForgeError::InvalidTitle);
        }
        if body.len() > 16_384 {
            return Err(ForgeError::InvalidBody);
        }
        Ok(Self {
            head_branch,
            base_branch,
            title,
            body,
        })
    }
}

fn is_valid_branch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && !s.contains("..")
        && !s.contains("//")
        && !s.ends_with('/')
        && !s.ends_with('.')
        && s.chars().all(|c| {
            !c.is_control()
                && !c.is_whitespace()
                && !matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
}

/// Persisted, forge-neutral result of a created/reused change request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestRef {
    pub url: String,
    pub number: u64,
}

/// Broker errors; never carry token material.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForgeError {
    #[error("forge operations require an https repository URL")]
    UnsupportedRepo,
    #[error("repo_url must not embed credentials")]
    EmbeddedCredentials,
    #[error("forge host `{host}` is not in the operator allowlist")]
    UnconfiguredHost { host: String },
    #[error("malformed forge project path in repo_url")]
    InvalidProject,
    #[error("invalid forge API base in operator configuration")]
    InvalidApiBase,
    #[error("invalid branch name for change request")]
    InvalidBranch,
    #[error("invalid change-request title")]
    InvalidTitle,
    #[error("change-request body exceeds size limit")]
    InvalidBody,
    #[error("no forge token configured for host `{host}`")]
    MissingToken { host: String },
    #[error("forge API request failed")]
    Api,
    #[error("forge API returned an unexpected response")]
    UnexpectedResponse,
    #[error("forge HTTP client could not be built")]
    ClientBuild,
}

/// Consumer-owned port: host-side PR (GitHub) / MR (GitLab) creation with
/// duplicate detection. Implementations own auth headers, timeouts, and
/// response bounds; the token never reaches the sandbox.
#[async_trait]
pub trait ForgeBroker: Send + Sync + 'static {
    /// Returns the existing open change request for `head_branch` if one
    /// exists, otherwise creates it. Re-running must not duplicate.
    async fn create_change_request(
        &self,
        target: &ForgeTarget,
        input: &ChangeRequestInput,
    ) -> Result<ChangeRequestRef, ForgeError>;
}

/// Replace every occurrence of `secret` in `text` (git errors notoriously
/// echo URLs). Returns the input unchanged when there is nothing to scrub.
#[must_use]
pub fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_owned();
    }
    text.replace(secret, "***")
}

// --- Pure adapter helpers (URL/body shapes differ per forge) ---

#[must_use]
pub fn create_url(target: &ForgeTarget) -> String {
    match target.kind {
        ForgeKind::GitHub => format!("{}/repos/{}/pulls", target.api_base, target.project),
        ForgeKind::GitLab => format!(
            "{}/projects/{}/merge_requests",
            target.api_base,
            target.encoded_project()
        ),
    }
}

#[must_use]
pub fn list_existing_url(target: &ForgeTarget, head_branch: &str) -> String {
    // Encode query values with the form serializer (branch names carry `/`).
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    match target.kind {
        ForgeKind::GitHub => format!(
            "{}/repos/{}/pulls?{}",
            target.api_base,
            target.project,
            q.append_pair("head", &format!("{}:{}", target.owner(), head_branch))
                .append_pair("state", "open")
                .finish()
        ),
        ForgeKind::GitLab => format!(
            "{}/projects/{}/merge_requests?{}",
            target.api_base,
            target.encoded_project(),
            q.append_pair("source_branch", head_branch)
                .append_pair("state", "opened")
                .finish()
        ),
    }
}

#[must_use]
pub fn create_body(target: &ForgeTarget, input: &ChangeRequestInput) -> Value {
    match target.kind {
        ForgeKind::GitHub => json!({
            "title": input.title,
            "body": input.body,
            "head": input.head_branch,
            "base": input.base_branch,
        }),
        ForgeKind::GitLab => json!({
            "title": input.title,
            "description": input.body,
            "source_branch": input.head_branch,
            "target_branch": input.base_branch,
        }),
    }
}

/// Parse one forge API object into its persisted URL/number, if well-formed.
#[must_use]
pub fn parse_change_request(kind: ForgeKind, value: &Value) -> Option<ChangeRequestRef> {
    let (url_key, num_key) = match kind {
        ForgeKind::GitHub => ("html_url", "number"),
        ForgeKind::GitLab => ("web_url", "iid"),
    };
    let url = value.get(url_key)?.as_str()?;
    let number = value.get(num_key)?.as_u64()?;
    if url::Url::parse(url).is_ok_and(|u| u.scheme() == "https") {
        Some(ChangeRequestRef {
            url: url.to_owned(),
            number,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_public_and_self_managed_forges_and_fails_closed() {
        let cfg = ForgeConfig::new(vec![
            ForgeHost {
                host: "ghes.example.com".to_owned(),
                kind: ForgeKind::GitHub,
                api_base: "https://ghes.example.com/api/v3".to_owned(),
            },
            ForgeHost {
                host: "gitlab.example.com".to_owned(),
                kind: ForgeKind::GitLab,
                api_base: "https://gitlab.example.com/api/v4".to_owned(),
            },
        ])
        .unwrap();
        // Operator hosts merge onto the public defaults (never replace
        // them), so github.com still resolves alongside self-managed ones.
        let merged = ForgeConfig::with_defaults_plus(vec![ForgeHost {
            host: "ghes.example.com".to_owned(),
            kind: ForgeKind::GitHub,
            api_base: "https://ghes.example.com/api/v3".to_owned(),
        }])
        .unwrap();
        assert!(merged.resolve("https://github.com/o/r.git").is_ok());
        assert!(merged.resolve("https://ghes.example.com/o/r.git").is_ok());
        let mut cfg = cfg;
        cfg.hosts.extend(ForgeConfig::with_public_defaults().hosts);
        let gh = cfg
            .resolve("https://ghes.example.com/acme/app.git")
            .unwrap();
        assert_eq!(gh.api_base, "https://ghes.example.com/api/v3");
        assert_eq!(gh.project, "acme/app");
        let gl = cfg
            .resolve("https://gitlab.example.com/g/sub/p.git")
            .unwrap();
        assert_eq!(gl.encoded_project(), "g%2Fsub%2Fp");
        // `...git` strips to `..` after Url::parse normalization; both
        // dot segments must fail closed, never become the project.
        assert!(cfg.resolve("https://ghes.example.com/o/...git").is_err());
        assert!(cfg.resolve("https://ghes.example.com/o/..git").is_err());
        assert!(cfg.resolve("https://unknown.example.com/o/r.git").is_err());
        assert!(cfg.resolve("https://oauth2:x@github.com/o/r.git").is_err());
        assert!(cfg.resolve("ssh://git@github.com/o/r.git").is_err());
    }

    #[test]
    fn builds_and_parses_change_requests_and_scrubs_secrets() {
        let cfg = ForgeConfig::with_public_defaults();
        let gh = cfg.resolve("https://github.com/o/r.git").unwrap();
        assert_eq!(create_url(&gh), "https://api.github.com/repos/o/r/pulls");
        let input = ChangeRequestInput::new(
            "factory/run-1".into(),
            "main".into(),
            "t".into(),
            "b".into(),
        )
        .unwrap();
        assert_eq!(create_body(&gh, &input)["head"], "factory/run-1");
        let parsed = parse_change_request(
            ForgeKind::GitHub,
            &json!({"html_url": "https://github.com/o/r/pull/7", "number": 7}),
        )
        .unwrap();
        assert_eq!(parsed.number, 7);
        assert_eq!(
            scrub_secret("https://oauth2:tok@x", "tok"),
            "https://oauth2:***@x"
        );
        assert!(
            ChangeRequestInput::new("-bad".into(), "main".into(), "t".into(), "b".into()).is_err()
        );
    }
}
