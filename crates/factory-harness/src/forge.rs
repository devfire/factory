use factory_core::forge::{
    ChangeRequestInput, ChangeRequestRef, ForgeBroker, ForgeConfig, ForgeError, ForgeHost,
    ForgeKind, ForgeTarget, ForgeToken, create_body, create_url, list_existing_url,
    parse_change_request,
};
use std::collections::HashMap;
use std::time::Duration;

/// Host-side HTTP adapter for [`ForgeBroker`] (issue #11). Tokens come from
/// the worker environment only, per host (`FACTORY_FORGE_TOKEN_<HOST>`,
/// host uppercased with `-`/`.` mapped to `_`); there is deliberately no
/// cross-host fallback, so one forge token is never sent to another forge.
/// The allowlist comes from `FACTORY_FORGE_HOSTS`
/// (`host=github|gitlab[:api_base],...`) merged on top of the public
/// defaults. Operators mint short-lived, repo-scoped tokens
/// (GitHub App installation token / GitLab project access token) and
/// rotate them out-of-band; no token ever enters the sandbox.
pub struct HttpForgeBroker {
    client: reqwest::Client,
    config: ForgeConfig,
    tokens: HashMap<String, ForgeToken>,
}

impl std::fmt::Debug for HttpForgeBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpForgeBroker")
            .field("config", &self.config)
            .field("token_hosts", &self.tokens.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Credentials for host-side git clone/fetch/push over HTTPS. The token
/// travels only in the host git process environment (`FACTORY_GIT_TOKEN`,
/// read by a temp `GIT_ASKPASS` script) — never in argv, the remote URL,
/// or the persisted `.git/config`.
#[derive(Clone)]
pub struct GitAuth {
    pub username: String,
    host: String,
    token: ForgeToken,
}

impl std::fmt::Debug for GitAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitAuth")
            .field("username", &self.username)
            .field("host", &self.host)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl GitAuth {
    #[must_use]
    pub fn token(&self) -> &str {
        self.token.expose()
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }
}

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

impl HttpForgeBroker {
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidApiBase`] for malformed allowlist
    /// entries from [`HttpForgeBroker::from_env`].
    #[must_use]
    pub fn new(
        client: reqwest::Client,
        config: ForgeConfig,
        tokens: HashMap<String, ForgeToken>,
    ) -> Self {
        Self {
            client,
            config,
            tokens,
        }
    }

    /// Build from worker environment. Returns `None` when no forge token
    /// is configured at all (brokered operations then fail closed at the
    /// call site with a clear error).
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidApiBase`] for malformed
    /// `FACTORY_FORGE_HOSTS` entries, or [`ForgeError::ClientBuild`] if
    /// the HTTP client cannot be constructed.
    pub fn from_env() -> Result<Option<Self>, ForgeError> {
        // Merge custom hosts onto the public defaults (never replace
        // them), then load a token for every configured host so
        // self-managed hosts resolve instead of failing MissingToken.
        let mut config = ForgeConfig::with_public_defaults();
        if let Ok(raw) = std::env::var("FACTORY_FORGE_HOSTS")
            && !raw.trim().is_empty()
        {
            let mut extra = Vec::new();
            for entry in raw.split(',') {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let Some((host, spec)) = entry.split_once('=') else {
                    return Err(ForgeError::InvalidApiBase);
                };
                let (kind, api_base) = match spec.split_once(':') {
                    Some((k, base)) => (parse_kind(k)?, base.trim().to_owned()),
                    None => match parse_kind(spec)? {
                        ForgeKind::GitHub => {
                            (ForgeKind::GitHub, "https://api.github.com".to_owned())
                        }
                        ForgeKind::GitLab => (ForgeKind::GitLab, format!("https://{host}/api/v4")),
                    },
                };
                extra.push(ForgeHost {
                    host: host.trim().to_ascii_lowercase(),
                    kind,
                    api_base,
                });
            }
            config = ForgeConfig::with_defaults_plus(extra)?;
        }
        let mut tokens = HashMap::new();
        for host in config.hosts() {
            let key = format!(
                "FACTORY_FORGE_TOKEN_{}",
                host.host.to_ascii_uppercase().replace(['-', '.'], "_")
            );
            if let Ok(tok) = std::env::var(&key)
                && !tok.is_empty()
            {
                tokens.insert(host.host.clone(), ForgeToken::new(tok));
            }
        }
        if tokens.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            client: default_client()?,
            config,
            tokens,
        }))
    }

    /// Resolve `repo_url` against the operator allowlist (fail-closed).
    ///
    /// # Errors
    ///
    /// Returns the [`ForgeConfig::resolve`] error for unsupported or
    /// unconfigured remotes.
    pub fn resolve_target(&self, repo_url: &str) -> Result<ForgeTarget, ForgeError> {
        self.config.resolve(repo_url)
    }

    fn token_for(&self, target: &ForgeTarget) -> Result<&ForgeToken, ForgeError> {
        self.tokens
            .get(&target.host)
            .ok_or_else(|| ForgeError::MissingToken {
                host: target.host.clone(),
            })
    }

    /// Brokered credentials for git clone/fetch/push, if this broker has
    /// a token for the repo's host. `None` leaves git to host config
    /// (dev/local remotes).
    #[must_use]
    pub fn git_auth_for(&self, repo_url: &str) -> Option<GitAuth> {
        let target = self.config.resolve(repo_url).ok()?;
        let token = self.token_for(&target).ok()?;
        Some(GitAuth {
            username: target.git_username().to_owned(),
            host: target.host.clone(),
            token: token.clone(),
        })
    }

    /// Token values for output scrubbing (caller keeps them out of logs).
    #[must_use]
    pub fn token_values(&self) -> Vec<String> {
        self.tokens
            .values()
            .map(|t| t.expose().to_owned())
            .collect()
    }

    async fn send_bounded(
        &self,
        target: &ForgeTarget,
        req: reqwest::RequestBuilder,
    ) -> Result<serde_json::Value, ForgeError> {
        let token = self.token_for(target)?;
        let req = match target.kind {
            ForgeKind::GitHub => req
                .header("Authorization", format!("Bearer {}", token.expose()))
                .header("Accept", "application/vnd.github+json"),
            ForgeKind::GitLab => req.header("PRIVATE-TOKEN", token.expose()),
        };
        let resp = req.send().await.map_err(|_| ForgeError::Api)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Api);
        }
        let mut resp = resp;
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| ForgeError::Api)? {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(ForgeError::UnexpectedResponse);
            }
            buf.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&buf).map_err(|_| ForgeError::UnexpectedResponse)
    }
}

fn parse_kind(s: &str) -> Result<ForgeKind, ForgeError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "github" => Ok(ForgeKind::GitHub),
        "gitlab" => Ok(ForgeKind::GitLab),
        _ => Err(ForgeError::InvalidApiBase),
    }
}

fn default_client() -> Result<reqwest::Client, ForgeError> {
    // No silent fallback: a client without the timeout / no-redirect
    // policy would follow redirects (carrying the token to another
    // host) and wait unboundedly. GitHub REST also requires a
    // non-empty User-Agent, so set one explicitly.
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("factory-forge/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| ForgeError::ClientBuild)
}

#[async_trait::async_trait]
impl ForgeBroker for HttpForgeBroker {
    async fn create_change_request(
        &self,
        target: &ForgeTarget,
        input: &ChangeRequestInput,
    ) -> Result<ChangeRequestRef, ForgeError> {
        // Idempotency: reuse an existing open PR/MR for the head branch.
        let list = self
            .send_bounded(
                target,
                self.client
                    .get(list_existing_url(target, &input.head_branch)),
            )
            .await?;
        if let Some(first) = list.as_array().and_then(|a| a.first())
            && let Some(existing) = parse_change_request(target.kind, first)
        {
            return Ok(existing);
        }
        let created = self
            .send_bounded(
                target,
                self.client
                    .post(create_url(target))
                    .json(&create_body(target, input)),
            )
            .await?;
        parse_change_request(target.kind, &created).ok_or(ForgeError::UnexpectedResponse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn broker_for(server: &MockServer, kind: ForgeKind) -> HttpForgeBroker {
        let api_base = if kind == ForgeKind::GitHub {
            server.uri()
        } else {
            format!("{}/api/v4", server.uri())
        };
        let config = ForgeConfig::new(vec![ForgeHost {
            host: "forge.example.com".to_owned(),
            kind,
            api_base,
        }])
        .unwrap();
        HttpForgeBroker::new(
            default_client().unwrap(),
            config,
            HashMap::from([(
                "forge.example.com".to_owned(),
                ForgeToken::new("canary-token".to_owned()),
            )]),
        )
    }

    #[tokio::test]
    async fn github_creates_then_reuses_open_pull_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/pulls"))
            .and(query_param("state", "open"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/o/r/pulls"))
            .respond_with(ResponseTemplate::new(201).set_body_json(
                serde_json::json!({"html_url": "https://github.com/o/r/pull/3", "number": 3}),
            ))
            .mount(&server)
            .await;
        let broker = broker_for(&server, ForgeKind::GitHub);
        let target = ForgeTarget {
            kind: ForgeKind::GitHub,
            host: "forge.example.com".to_owned(),
            api_base: server.uri(),
            project: "o/r".to_owned(),
        };
        let input = ChangeRequestInput::new(
            "factory/run-1".into(),
            "main".into(),
            "t".into(),
            "b".into(),
        )
        .unwrap();
        let created = broker.create_change_request(&target, &input).await.unwrap();
        assert_eq!(created.number, 3);
        // Second run: the list now returns the open PR; no duplicate POST.
        Mock::given(method("GET"))
            .and(path("/repos/o/r/pulls"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!([{"html_url": "https://github.com/o/r/pull/3", "number": 3}]),
            ))
            .mount(&server)
            .await;
        let reused = broker.create_change_request(&target, &input).await.unwrap();
        assert_eq!(reused, created);
    }
}
