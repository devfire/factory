//! GitHub App configuration and host-side git credentials.

use factory_core::forge::{ForgeError, ForgeToken};
use secrecy::SecretString;
use std::fmt;

pub(super) const PUBLIC_HOST: &str = "github.com";

/// Credentials for host-side git over HTTPS. The token travels only in the
/// host git process environment (read by a temp `GIT_ASKPASS` script), never
/// in argv, the remote URL, or the persisted `.git/config`.
#[derive(Clone)]
pub struct GitAuth {
    pub username: String,
    host: String,
    token: ForgeToken,
}

impl fmt::Debug for GitAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitAuth")
            .field("username", &self.username)
            .field("host", &self.host)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl GitAuth {
    /// Auth with an installation token for `host`.
    #[must_use]
    pub fn installation(host: &str, token: ForgeToken) -> Self {
        Self {
            username: "x-access-token".to_owned(),
            host: host.to_owned(),
            token,
        }
    }

    #[must_use]
    pub fn token(&self) -> &str {
        self.token.expose()
    }

    #[must_use]
    pub const fn forge_token(&self) -> &ForgeToken {
        &self.token
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }
}

/// The App's OAuth client, needed only to verify who is connecting.
#[derive(Clone)]
pub struct GitHubAppOAuth {
    pub client_id: String,
    pub client_secret: SecretString,
}

/// Operator configuration of the deployment's GitHub App.
#[derive(Clone)]
pub struct GitHubAppConfig {
    pub app_id: u64,
    pub slug: String,
    pub private_key_pem: SecretString,
    /// `github.com` or a GitHub Enterprise Server host.
    pub host: String,
    /// `None` on a worker, which never connects installations.
    pub oauth: Option<GitHubAppOAuth>,
}

impl GitHubAppConfig {
    /// Reads `FACTORY_GITHUB_APP_*`. `Ok(None)` when no App is configured;
    /// a partial configuration is an error, never a silently disabled App.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::Configuration`] for a partial or malformed
    /// configuration.
    pub fn from_env() -> Result<Option<Self>, ForgeError> {
        Self::from_vars(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
    }

    pub(super) fn from_vars(
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ForgeError> {
        let invalid = |reason: &str| ForgeError::Configuration(reason.to_owned());
        let key = match (
            var("FACTORY_GITHUB_APP_PRIVATE_KEY"),
            var("FACTORY_GITHUB_APP_PRIVATE_KEY_FILE"),
        ) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "set only one of FACTORY_GITHUB_APP_PRIVATE_KEY and \
                     FACTORY_GITHUB_APP_PRIVATE_KEY_FILE",
                ));
            }
            (Some(inline), None) => Some(inline),
            (None, Some(path)) => Some(
                std::fs::read_to_string(path)
                    .map_err(|_| invalid("FACTORY_GITHUB_APP_PRIVATE_KEY_FILE cannot be read"))?,
            ),
            (None, None) => None,
        };
        let (app_id, slug, key) = match (
            var("FACTORY_GITHUB_APP_ID"),
            var("FACTORY_GITHUB_APP_SLUG"),
            key,
        ) {
            (None, None, None) => return Ok(None),
            (Some(app_id), Some(slug), Some(key)) => (app_id, slug, key),
            _ => {
                return Err(invalid(
                    "FACTORY_GITHUB_APP_ID, FACTORY_GITHUB_APP_SLUG and a private key \
                     must be set together",
                ));
            }
        };
        let oauth = match (
            var("FACTORY_GITHUB_APP_CLIENT_ID"),
            var("FACTORY_GITHUB_APP_CLIENT_SECRET"),
        ) {
            (Some(client_id), Some(secret)) => Some(GitHubAppOAuth {
                client_id,
                client_secret: SecretString::from(secret),
            }),
            (None, None) => None,
            _ => {
                return Err(invalid(
                    "FACTORY_GITHUB_APP_CLIENT_ID and FACTORY_GITHUB_APP_CLIENT_SECRET must be \
                     set together",
                ));
            }
        };
        let host = var("FACTORY_GITHUB_APP_HOST")
            .unwrap_or_else(|| PUBLIC_HOST.to_owned())
            .to_ascii_lowercase();
        if !url::Host::parse(&host).is_ok_and(|parsed| parsed.to_string() == host) {
            return Err(invalid("FACTORY_GITHUB_APP_HOST must be a bare host name"));
        }
        if !slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(invalid("FACTORY_GITHUB_APP_SLUG is not a GitHub App slug"));
        }
        Ok(Some(Self {
            app_id: app_id
                .trim()
                .parse()
                .map_err(|_| invalid("FACTORY_GITHUB_APP_ID must be a number"))?,
            slug,
            private_key_pem: SecretString::from(key),
            host,
            oauth,
        }))
    }
}
