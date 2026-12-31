//! GitHub App adapter (issue #145) for [`ForgeTaskApi`] and
//! [`ForgeConnectApi`]. The App's private key stays in this process; every
//! repository access uses a freshly minted, narrowed installation token.

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use factory_core::forge::{
    ChangeRequestInput, ChangeRequestRef, CommitAuthor, ForgeAccountType, ForgeConnectApi,
    ForgeError, ForgeRepository, ForgeTaskApi, ForgeToken, RepositoryGrant, TokenScope,
    VerifiedInstallation,
};
use factory_core::ids::CommitSha;
use reqwest::{Method, RequestBuilder, StatusCode};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject as _;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::OnceCell;
use url::Url;

const MAX_RESPONSE_BYTES: usize = 512 * 1024;
/// Repository discovery page size: a full GitHub repository object is about
/// 5.5 KiB, so 30 fit under the response cap where 100 do not.
const REPOSITORY_PAGE_SIZE: usize = 30;
/// Discovery cap, in pages: 34 * 30 >= the documented 1,000-repository maximum.
const MAX_REPOSITORY_PAGES: u32 = 34;
/// Most pages of 100 installations read for one person.
const MAX_INSTALLATION_PAGES: u32 = 10;
const PUBLIC_HOST: &str = "github.com";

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

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ForgeError> {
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
struct Installation {
    id: i64,
    account: Account,
    suspended_at: Option<String>,
}

#[derive(Deserialize)]
struct Installations {
    installations: Vec<Installation>,
}

#[derive(Deserialize)]
struct Membership {
    state: String,
    role: String,
}

#[derive(Deserialize)]
struct PullRequest {
    html_url: String,
    number: u64,
}

/// A failed call: the HTTP status when GitHub answered with one, plus the
/// bounded reason GitHub gave, when it sent one.
struct Failed {
    status: Option<StatusCode>,
    detail: Option<String>,
}

impl Failed {
    fn none() -> Self {
        Self {
            status: None,
            detail: None,
        }
    }

    /// Maps a refusal to `refused`; anything that may pass later stays
    /// `ForgeError::Api`. Redirects are never transient: with redirects
    /// disabled a 3xx means the stored path is stale (e.g. a rename).
    fn into_error(self, refused: ForgeError) -> ForgeError {
        match self.status {
            Some(status) if status.is_redirection() => ForgeError::UnexpectedResponse,
            Some(
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY,
            ) => refused,
            Some(StatusCode::UNAUTHORIZED) => ForgeError::Authorization,
            _ => ForgeError::Api,
        }
    }

    /// For a refusal GitHub explained (422): the typed error names the cause.
    fn into_rejected(self) -> ForgeError {
        match self.status {
            Some(StatusCode::UNPROCESSABLE_ENTITY) if self.detail.is_some() => {
                ForgeError::Rejected(self.detail.unwrap_or_default())
            }
            _ => self.into_error(ForgeError::UnexpectedResponse),
        }
    }
}

/// GitHub's reason for a refusal: the first `errors[].message`, else a
/// text built from `errors[0]`'s `resource`/`field`/`code`, else its
/// top-level message, bounded to 512 chars. Never carries token material.
fn error_detail(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    // The specific reason lives in errors[].message; the top-level
    // message is usually a generic "Validation Failed". Field errors
    // (e.g. a missing base branch) carry no message at all, only
    // resource/field/code, so build the text from those before
    // falling back to the generic top-level message.
    let first_error = value
        .get("errors")
        .and_then(Value::as_array)
        .and_then(|errors| errors.first());
    let message = first_error
        .and_then(|first| first.get("message"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            first_error.and_then(|first| {
                let resource = first.get("resource").and_then(Value::as_str);
                let field = first.get("field").and_then(Value::as_str);
                let code = first.get("code").and_then(Value::as_str);
                match (resource, field, code) {
                    (None, None, None) => None,
                    (resource, field, code) => {
                        let mut text = String::new();
                        if let Some(resource) = resource {
                            text.push_str(resource);
                        }
                        if let Some(field) = field {
                            if !text.is_empty() {
                                text.push('.');
                            }
                            text.push_str(field);
                        }
                        if let Some(code) = code {
                            text.push_str(": ");
                            text.push_str(code);
                        }
                        Some(text)
                    }
                }
            })
        })
        .or_else(|| {
            value
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })?;
    let bounded: String = message.chars().take(512).collect();
    (!bounded.trim().is_empty()).then_some(bounded)
}

async fn send(request: RequestBuilder) -> Result<Vec<u8>, Failed> {
    send_capped(request, MAX_RESPONSE_BYTES).await
}

/// send with an explicit response cap: the issue-comment scan needs more
/// than the default (a page of comments can legitimately exceed it).
async fn send_capped(request: RequestBuilder, cap: usize) -> Result<Vec<u8>, Failed> {
    let mut response = request.send().await.map_err(|_| Failed::none())?;
    let status = response.status();
    // A rate limit is a 403 too, and passes: primary (429, or remaining 0)
    // and secondary (403 with Retry-After; the body form is detected below).
    let limited = status == StatusCode::TOO_MANY_REQUESTS
        || response
            .headers()
            .get("x-ratelimit-remaining")
            .is_some_and(|v| v.as_bytes() == b"0")
        || response.headers().contains_key("retry-after");
    if !status.is_success() {
        // Read a bounded slice of the error body for GitHub's reason.
        let mut error_body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failed::none())? {
            if error_body.len().saturating_add(chunk.len()) > 16 * 1024 {
                break;
            }
            error_body.extend_from_slice(&chunk);
        }
        let detail = error_detail(&error_body);
        let secondary = detail
            .as_deref()
            .is_some_and(|text| text.to_ascii_lowercase().contains("secondary rate limit"));
        if let Some(detail) = &detail {
            tracing::warn!(%status, github_detail = %detail, "GitHub refused the request");
        }
        if limited || secondary {
            return Err(Failed::none());
        }
        return Err(Failed {
            status: Some(status),
            detail,
        });
    }
    factory_egress::read_body_capped(response, cap)
        .await
        .map_err(|_| Failed::none())
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, ForgeError> {
    serde_json::from_slice(body).map_err(|_| ForgeError::UnexpectedResponse)
}

fn permissions(scope: TokenScope) -> Value {
    match scope {
        TokenScope::Read => json!({ "contents": "read" }),
        TokenScope::Push => json!({ "contents": "write" }),
        TokenScope::ChangeRequest => json!({ "contents": "write", "pull_requests": "write" }),
        TokenScope::IssueComment => json!({ "issues": "write" }),
    }
}

fn is_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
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

    /// Pages one discovery crawl over the installation repository list with an
    /// already-minted token. The caller owns the token and must revoke it.
    async fn list_installation_repositories_with_token(
        &self,
        token: &ForgeToken,
    ) -> Result<Vec<ForgeRepository>, ForgeError> {
        #[derive(Deserialize)]
        struct InstallationRepositories {
            repositories: Vec<Repo>,
        }
        let mut collected = Vec::new();
        for page in 1..=MAX_REPOSITORY_PAGES {
            let request = self
                .request(Method::GET, "/installation/repositories")
                .bearer_auth(token.expose())
                .query(&[
                    ("per_page", REPOSITORY_PAGE_SIZE.to_string()),
                    ("page", page.to_string()),
                ]);
            let listed: InstallationRepositories = decode(
                &send(request)
                    .await
                    .map_err(|e| e.into_error(ForgeError::AccessRevoked))?,
            )?;
            let count = listed.repositories.len();
            collected.extend(listed.repositories.into_iter().filter_map(|r| {
                (is_path_segment(&r.name) && is_path_segment(&r.owner.login)).then_some(
                    ForgeRepository {
                        forge_repository_id: r.id,
                        clone_url: format!("{}/{}/{}.git", self.web_base, r.owner.login, r.name),
                        owner: r.owner.login,
                        name: r.name,
                    },
                )
            }));
            if count < REPOSITORY_PAGE_SIZE {
                break;
            }
        }
        Ok(collected)
    }

    /// The App's installations that `user_token` can see, which includes
    /// accounts the person merely collaborates on.
    async fn user_installations(
        &self,
        user_token: &ForgeToken,
    ) -> Result<Vec<Installation>, ForgeError> {
        let mut all = Vec::new();
        for page in 1..=MAX_INSTALLATION_PAGES {
            let request = self
                .request(Method::GET, "/user/installations")
                .query(&[("per_page", 100), ("page", page)])
                .bearer_auth(user_token.expose());
            let body: Installations = decode(
                &send(request)
                    .await
                    .map_err(|e| e.into_error(ForgeError::Authorization))?,
            )?;
            let last = body.installations.len() < 100;
            all.extend(body.installations);
            if last {
                break;
            }
        }
        Ok(all)
    }

    /// Whether the person behind `user_token` (user `me`) administers
    /// `account`. Access to an installation is not enough: GitHub grants it
    /// to mere collaborators.
    async fn administers(
        &self,
        user_token: &ForgeToken,
        me: i64,
        account: &Account,
    ) -> Result<Option<ForgeAccountType>, ForgeError> {
        match account.kind.as_str() {
            "User" => Ok((account.id == me).then_some(ForgeAccountType::User)),
            "Organization" if is_path_segment(&account.login) => {
                let request = self
                    .request(
                        Method::GET,
                        &format!("/user/memberships/orgs/{}", account.login),
                    )
                    .bearer_auth(user_token.expose());
                match send(request).await {
                    Ok(body) => {
                        let membership: Membership = decode(&body)?;
                        Ok((membership.state == "active" && membership.role == "admin")
                            .then_some(ForgeAccountType::Organization))
                    }
                    Err(Failed {
                        status: Some(StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
                        ..
                    }) => Ok(None),
                    Err(failed) => Err(failed.into_error(ForgeError::NotAdministrator)),
                }
            }
            _ => Err(ForgeError::UnexpectedResponse),
        }
    }

    async fn user_token(&self, code: &str, verifier: &str) -> Result<ForgeToken, ForgeError> {
        let oauth = self.oauth.as_ref().ok_or_else(|| {
            ForgeError::Configuration("the App's OAuth client is not configured".to_owned())
        })?;
        let token = factory_egress::github::exchange_code(
            &self.client,
            &format!("{}/login/oauth/access_token", self.web_base),
            &oauth.client_id,
            &oauth.client_secret,
            code,
            verifier,
            MAX_RESPONSE_BYTES,
        )
        .await
        .map_err(|err| match err {
            factory_egress::github::GithubExchangeError::InvalidResponse => {
                ForgeError::UnexpectedResponse
            }
            factory_egress::github::GithubExchangeError::Refused
            | factory_egress::github::GithubExchangeError::Transport(_)
            | factory_egress::github::GithubExchangeError::TooLarge => ForgeError::Authorization,
        })?;
        Ok(ForgeToken::new(token.expose_secret().to_owned()))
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

#[async_trait]
impl ForgeConnectApi for GitHubApp {
    fn host(&self) -> &str {
        &self.host
    }

    fn app_slug(&self) -> &str {
        &self.slug
    }

    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url {
        factory_egress::github::authorize_url(
            &self.web_base,
            self.oauth.as_ref().map(|oauth| oauth.client_id.as_str()),
            None,
            state,
            pkce_challenge,
        )
    }

    fn install_url(&self) -> Url {
        let apps = if self.host == PUBLIC_HOST {
            "apps"
        } else {
            "github-apps"
        };
        // The host and slug were validated, so this parses.
        #[allow(clippy::expect_used)]
        Url::parse(&format!(
            "{}/{apps}/{}/installations/new",
            self.web_base, self.slug
        ))
        .expect("validated host and slug form a URL")
    }

    async fn verify_installations(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<Vec<VerifiedInstallation>, ForgeError> {
        let user_token = self.user_token(code, pkce_verifier).await?;
        let installations = self.user_installations(&user_token).await?;
        if installations.is_empty() {
            return Err(ForgeError::NotInstalled);
        }
        let request = self
            .request(Method::GET, "/user")
            .bearer_auth(user_token.expose());
        let me: Account = decode(
            &send(request)
                .await
                .map_err(|e| e.into_error(ForgeError::Authorization))?,
        )?;
        let mut verified = Vec::new();
        for installation in installations {
            if installation.suspended_at.is_some() {
                continue;
            }
            let account = installation.account;
            if let Some(account_type) = self.administers(&user_token, me.id, &account).await? {
                verified.push(VerifiedInstallation {
                    installation_id: installation.id,
                    account_id: account.id,
                    account_login: account.login,
                    account_type,
                });
            }
        }
        if verified.is_empty() {
            return Err(ForgeError::NotAdministrator);
        }
        Ok(verified)
    }

    async fn find_repository(
        &self,
        installation_id: i64,
        owner: &str,
        name: &str,
    ) -> Result<ForgeRepository, ForgeError> {
        if !is_path_segment(owner) || !is_path_segment(name) {
            return Err(ForgeError::RepositoryNotAccessible);
        }
        // A token can only be minted for a repository the installation holds.
        let body = json!({ "repositories": [name], "permissions": { "metadata": "read" } });
        let minted = self
            .access_token(installation_id, &body, ForgeError::RepositoryNotAccessible)
            .await?;
        self.revoke_token(&ForgeToken::new(minted.token)).await;
        let repo = minted
            .repositories
            .into_iter()
            .find(|r| r.owner.login.eq_ignore_ascii_case(owner))
            .filter(|r| is_path_segment(&r.name) && is_path_segment(&r.owner.login))
            .ok_or(ForgeError::RepositoryNotAccessible)?;
        Ok(ForgeRepository {
            forge_repository_id: repo.id,
            clone_url: format!("{}/{}/{}.git", self.web_base, repo.owner.login, repo.name),
            owner: repo.owner.login,
            name: repo.name,
        })
    }

    async fn list_installation_repositories(
        &self,
        installation_id: i64,
    ) -> Result<Vec<ForgeRepository>, ForgeError> {
        // Mint a token narrowed to repository metadata: listing names needs
        // nothing else, and /installation/repositories rejects the App JWT.
        let minted = self
            .access_token(
                installation_id,
                &json!({ "permissions": { "metadata": "read" } }),
                ForgeError::AccessRevoked,
            )
            .await?;
        let token = ForgeToken::new(minted.token);
        let result = self.list_installation_repositories_with_token(&token).await;
        // Always revoke the short-lived installation token, on failure too.
        self.revoke_token(&token).await;
        result
    }

    async fn resolve_commit(
        &self,
        grant: &RepositoryGrant,
        reference: &str,
    ) -> Result<CommitSha, ForgeError> {
        if !is_path_segment(&grant.owner) || !is_path_segment(&grant.name) {
            return Err(ForgeError::RepositoryNotAccessible);
        }
        // The same rules keep the ref inside its path: no `..`, `?` or
        // leading `-`; `#` and `%` are percent-encoded below.
        if !factory_dsl::is_valid_branch(reference) {
            return Err(ForgeError::RefNotFound);
        }
        let mut url = Url::parse(&format!(
            "{}/repositories/{}/commits",
            self.api_base, grant.forge_repository_id
        ))
        .map_err(|_| ForgeError::UnexpectedResponse)?;
        url.path_segments_mut()
            .map_err(|()| ForgeError::UnexpectedResponse)?
            .extend(reference.split('/'));
        let token = self.mint_token(grant, TokenScope::Read).await?;
        let request = self
            .client
            .get(url)
            // The bare commit ID, not the commit with its diff.
            .header("Accept", "application/vnd.github.sha")
            .bearer_auth(token.expose());
        let answer = send(request).await;
        self.revoke_token(&token).await;
        let body = answer.map_err(|failed| match failed.status {
            // 409 is an empty repository.
            Some(
                StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::CONFLICT,
            ) => ForgeError::RefNotFound,
            _ => failed.into_error(ForgeError::AccessRevoked),
        })?;
        std::str::from_utf8(&body)
            .ok()
            .and_then(|sha| CommitSha::parse(sha.trim()).ok())
            .ok_or(ForgeError::UnexpectedResponse)
    }
}

mod issues;

#[cfg(test)]
mod tests;
