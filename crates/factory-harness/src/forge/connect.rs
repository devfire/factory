//! GitHub App [`ForgeConnectApi`] implementation: OAuth installation
//! verification, repository discovery, and ref resolution.

use async_trait::async_trait;
use factory_core::forge::{
    ForgeAccountType, ForgeConnectApi, ForgeError, ForgeRepository, ForgeTaskApi, ForgeToken,
    RepositoryGrant, TokenScope, VerifiedInstallation,
};
use factory_core::ids::CommitSha;
use reqwest::{Method, StatusCode};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::json;
use url::Url;

use super::config::PUBLIC_HOST;
use super::http::{Failed, MAX_RESPONSE_BYTES, decode, is_path_segment, send};
use super::{Account, GitHubApp, Repo};

/// Repository discovery page size: a full GitHub repository object is about
/// 5.5 KiB, so 30 fit under the response cap where 100 do not.
const REPOSITORY_PAGE_SIZE: usize = 30;
/// Discovery cap, in pages: 34 * 30 >= the documented 1,000-repository maximum.
const MAX_REPOSITORY_PAGES: u32 = 34;
/// Most pages of 100 installations read for one person.
const MAX_INSTALLATION_PAGES: u32 = 10;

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

impl GitHubApp {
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
