//! GitHub App adapter (issue #145) for [`ForgeTaskApi`] and
//! [`ForgeConnectApi`]. The App's private key stays in this process; every
//! repository access uses a freshly minted, narrowed installation token.

mod config;
mod connect;
mod http;
mod issues;
#[cfg(test)]
mod tests;

pub use config::{GitAuth, GitHubAppConfig, GitHubAppOAuth};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use config::PUBLIC_HOST;
#[cfg(test)]
use factory_core::forge::ForgeConnectApi;
use factory_core::forge::{
    ChangeRequestInput, ChangeRequestRef, CommitAuthor, ForgeError, ForgeTaskApi, ForgeToken,
    RepositoryGrant, TokenScope,
};
#[cfg(test)]
use http::error_detail;
use http::{Failed, decode, is_path_segment, send, send_capped};
use reqwest::{Method, RequestBuilder};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject as _;
use secrecy::ExposeSecret;
#[cfg(test)]
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::OnceCell;
use url::Url;

/// HTTP client of one GitHub App.
pub struct GitHubApp {
    client: reqwest::Client,
    app_id: u64,
    slug: String,
    key: RsaKeyPair,
    host: String,
    web_base: String,
    api_base: String,
    oauth: Option<GitHubAppOAuth>,
    author: OnceCell<CommitAuthor>,
}

impl fmt::Debug for GitHubApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubApp")
            .field("app_id", &self.app_id)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct AccessToken {
    token: String,
    #[serde(default)]
    repositories: Vec<Repo>,
}

#[derive(Deserialize)]
struct Repo {
    id: i64,
    name: String,
    owner: Account,
}

#[derive(Deserialize)]
struct Account {
    id: i64,
    login: String,
    #[serde(rename = "type", default)]
    kind: String,
}

#[derive(Deserialize)]
struct PullRequest {
    html_url: String,
    number: u64,
}

fn permissions(scope: TokenScope) -> Value {
    match scope {
        TokenScope::Read => json!({ "contents": "read" }),
        TokenScope::Push => json!({ "contents": "write" }),
        TokenScope::ChangeRequest => json!({ "contents": "write", "pull_requests": "write" }),
        TokenScope::IssueComment => json!({ "issues": "write" }),
    }
}

impl GitHubApp {
    /// # Errors
    ///
    /// Returns [`ForgeError::Configuration`] for an unusable private key or
    /// if the HTTP client cannot be built.
    pub fn new(config: GitHubAppConfig) -> Result<Self, ForgeError> {
        let GitHubAppConfig {
            app_id,
            slug,
            private_key_pem,
            host,
            oauth,
        } = config;
        let api_base = if host == PUBLIC_HOST {
            "https://api.github.com".to_owned()
        } else {
            format!("https://{host}/api/v3")
        };
        let web_base = format!("https://{host}");
        let bad_key = || ForgeError::Configuration("unusable App private key".to_owned());
        let der = PrivateKeyDer::from_pem_slice(private_key_pem.expose_secret().as_bytes())
            .map_err(|_| bad_key())?;
        let key = match &der {
            PrivateKeyDer::Pkcs1(der) => RsaKeyPair::from_der(der.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(der) => RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()),
            PrivateKeyDer::Sec1(_) | _ => return Err(bad_key()),
        }
        .map_err(|_| bad_key())?;
        // No redirects (they could carry a token elsewhere), bounded waits,
        // and the User-Agent GitHub requires.
        let client = factory_egress::outbound_client(&factory_egress::ClientTimeouts {
            connect: Duration::from_secs(20),
            total: Some(Duration::from_secs(20)),
            read: None,
        })
        .user_agent(concat!("factory-forge/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| ForgeError::Configuration("HTTP client could not be built".to_owned()))?;
        Ok(Self {
            client,
            app_id,
            slug,
            key,
            host,
            web_base,
            api_base,
            oauth,
            author: OnceCell::new(),
        })
    }

    /// Whether this process can verify who connects an installation.
    #[must_use]
    pub const fn can_connect(&self) -> bool {
        self.oauth.is_some()
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.api_base))
            .header("Accept", "application/vnd.github+json")
    }

    /// The short-lived RS256 assertion that authenticates the App itself.
    fn app_jwt(&self) -> Result<String, ForgeError> {
        let broken = || ForgeError::Configuration("cannot sign with the App key".to_owned());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| broken())?
            .as_secs();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        // Backdated to tolerate clock drift; GitHub caps lifetime at 10 min.
        let claims = json!({
            "iat": now.saturating_sub(60),
            "exp": now.saturating_add(540),
            "iss": self.app_id.to_string(),
        });
        let message = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message.as_bytes(),
                &mut signature,
            )
            .map_err(|_| broken())?;
        Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    async fn access_token(
        &self,
        installation_id: i64,
        body: &Value,
        refused: ForgeError,
    ) -> Result<AccessToken, ForgeError> {
        let request = self
            .request(
                Method::POST,
                &format!("/app/installations/{installation_id}/access_tokens"),
            )
            .bearer_auth(self.app_jwt()?)
            .json(body);
        decode(&send(request).await.map_err(|e| e.into_error(refused))?)
    }
}

#[async_trait]
impl ForgeTaskApi for GitHubApp {
    async fn mint_token(
        &self,
        grant: &RepositoryGrant,
        scope: TokenScope,
    ) -> Result<ForgeToken, ForgeError> {
        if grant.host != self.host {
            return Err(ForgeError::AccessRevoked);
        }
        let body = json!({
            "repository_ids": [grant.forge_repository_id],
            "permissions": permissions(scope),
        });
        self.access_token(grant.installation_id, &body, ForgeError::AccessRevoked)
            .await
            .map(|minted| ForgeToken::new(minted.token))
    }

    async fn revoke_token(&self, token: &ForgeToken) {
        let request = self
            .request(Method::DELETE, "/installation/token")
            .bearer_auth(token.expose());
        if send(request).await.is_err() {
            tracing::warn!("could not revoke an installation token; it expires within an hour");
        }
    }

    async fn commit_author(&self, token: Option<&ForgeToken>) -> Result<CommitAuthor, ForgeError> {
        self.author
            .get_or_try_init(|| async {
                let name = format!("{}[bot]", self.slug);
                let mut request =
                    self.request(Method::GET, &format!("/users/{}%5Bbot%5D", self.slug));
                if let Some(token) = token {
                    request = request.bearer_auth(token.expose());
                }
                let bot: Account = decode(
                    &send(request)
                        .await
                        .map_err(|e| e.into_error(ForgeError::UnexpectedResponse))?,
                )?;
                Ok(CommitAuthor {
                    email: format!("{}+{name}@users.noreply.{}", bot.id, self.host),
                    name,
                })
            })
            .await
            .cloned()
    }

    async fn create_change_request(
        &self,
        token: &ForgeToken,
        grant: &RepositoryGrant,
        input: &ChangeRequestInput,
        trailer: &str,
    ) -> Result<ChangeRequestRef, ForgeError> {
        // By immutable repository id: a rename/transfer changes owner/name
        // (and the old path 301s) but never the id.
        let path = format!("/repositories/{}/pulls", grant.forge_repository_id);
        // Idempotency: reuse an open pull request for the head branch.
        let list = self
            .request(Method::GET, &path)
            .query(&[
                ("head", format!("{}:{}", grant.owner, input.head_branch())),
                ("state", "open".to_owned()),
            ])
            .bearer_auth(token.expose());
        let open: Vec<PullRequest> = decode(
            &send(list)
                .await
                .map_err(|e| e.into_error(ForgeError::AccessRevoked))?,
        )?;
        let pull = if let Some(existing) = open.into_iter().next() {
            existing
        } else {
            let create = self
                .request(Method::POST, &path)
                .bearer_auth(token.expose())
                .json(&json!({
                    "title": input.title(),
                    "body": format!("{}\n\n---\n{trailer}", input.body()),
                    "head": input.head_branch(),
                    "base": input.base_branch(),
                }));
            decode(&send(create).await.map_err(Failed::into_rejected)?)?
        };
        if !Url::parse(&pull.html_url).is_ok_and(|u| u.scheme() == "https") {
            return Err(ForgeError::UnexpectedResponse);
        }
        Ok(ChangeRequestRef {
            url: pull.html_url,
            number: pull.number,
        })
    }
}
