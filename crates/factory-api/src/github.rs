//! GitHub OAuth identity provider.
//!
//! The access token obtained during code exchange is used only inside
//! [`GithubProvider::authenticate`] to fetch the user identity and org
//! memberships, then discarded. It is never stored, returned, or logged.

use std::time::Duration;

use async_trait::async_trait;
use factory_core::identity::{
    AuthenticatedIdentity, ExternalIdentity, ExternalMembership, ExternalRole, IdentityError,
    IdentityProvider, ProviderKind,
};
use reqwest::header::{HeaderMap, LINK};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::client::read_bounded_bytes;

const AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const USER_URL: &str = "https://api.github.com/user";
const MEMBERSHIPS_URL: &str = "https://api.github.com/user/memberships/orgs";
const SCOPES: &str = "read:user read:org";
const GITHUB_API_ACCEPT: &str = "application/vnd.github+json";
const MAX_PAGES: usize = 20;
const MAX_OAUTH_RESPONSE_BYTES: usize = 1024 * 1024;

/// GitHub implementation of [`IdentityProvider`].
pub struct GithubProvider {
    client_id: String,
    client_secret: SecretString,
    client: reqwest::Client,
}

impl std::fmt::Debug for GithubProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubProvider")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct GithubUser {
    id: i64,
    login: String,
    email: Option<String>,
}

impl GithubProvider {
    /// Builds the provider with a 10-second-timeout HTTP client.
    ///
    /// Redirects are disabled so a 307/308 cannot forward the bearer
    /// token or the token-exchange body (`client_secret/code/verifier`)
    /// to another host.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::ClientBuildFailed`] if the HTTP client
    /// cannot be built.
    pub fn new(client_id: String, client_secret: SecretString) -> Result<Self, IdentityError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("factory")
            .build()
            .map_err(|_| IdentityError::ClientBuildFailed)?;
        Ok(Self {
            client_id,
            client_secret,
            client,
        })
    }
}

async fn bounded_json<T: DeserializeOwned>(
    response: reqwest::Response,
    err: impl Fn(String) -> IdentityError,
) -> Result<T, IdentityError> {
    let bytes = read_bounded_bytes(response, MAX_OAUTH_RESPONSE_BYTES)
        .await
        .map_err(|e| err(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| err(e.to_string()))
}

#[async_trait]
impl IdentityProvider for GithubProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Github
    }

    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url {
        // The base URL is a compile-time constant and must parse.
        #[allow(clippy::expect_used)]
        let mut url = Url::parse(AUTHORIZE_URL).expect("static authorize URL parses");
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("scope", SCOPES)
            .append_pair("state", state)
            .append_pair("code_challenge", pkce_challenge)
            .append_pair("code_challenge_method", "S256");
        url
    }

    async fn authenticate(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<AuthenticatedIdentity, IdentityError> {
        let token = self.exchange_code(code, verifier).await?;
        let identity = self.fetch_user(&token).await?;
        let memberships = self.fetch_memberships(&token).await?;
        // `token` (a SecretString) is dropped here, never logged or returned.
        Ok(AuthenticatedIdentity {
            identity,
            memberships,
        })
    }
}

impl GithubProvider {
    async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<SecretString, IdentityError> {
        let form = [
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.expose_secret()),
            ("code", code),
            ("code_verifier", verifier),
        ];
        let response = self
            .client
            .post(TOKEN_URL)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|_| IdentityError::ExchangeFailed)?;
        if !response.status().is_success() {
            return Err(IdentityError::ExchangeFailed);
        }
        let body: serde_json::Value =
            bounded_json(response, |_| IdentityError::ExchangeFailed).await?;
        // GitHub reports OAuth errors in a 200 JSON body (`error` field).
        if body.get("error").is_some() {
            return Err(IdentityError::ExchangeFailed);
        }
        let access_token = body
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|token| !token.is_empty())
            .ok_or(IdentityError::ExchangeFailed)?;
        Ok(SecretString::from(access_token.to_owned()))
    }

    async fn fetch_user(&self, token: &SecretString) -> Result<ExternalIdentity, IdentityError> {
        let response = self
            .client
            .get(USER_URL)
            .header("Accept", GITHUB_API_ACCEPT)
            .bearer_auth(token.expose_secret())
            .send()
            .await
            .map_err(|_| IdentityError::IdentityFetchFailed)?;
        if !response.status().is_success() {
            return Err(IdentityError::IdentityFetchFailed);
        }
        let user: GithubUser = bounded_json(response, IdentityError::InvalidResponse).await?;
        Ok(ExternalIdentity {
            subject: user.id.to_string(),
            login: user.login,
            email: user.email,
        })
    }

    async fn fetch_memberships(
        &self,
        token: &SecretString,
    ) -> Result<Vec<ExternalMembership>, IdentityError> {
        let mut memberships = Vec::new();
        let mut next: Option<Url> = Url::parse(MEMBERSHIPS_URL).ok().map(|mut url| {
            url.query_pairs_mut().append_pair("per_page", "100");
            url
        });
        let mut page = 0;
        while let Some(url) = next.take() {
            page += 1;
            if page > MAX_PAGES {
                return Err(IdentityError::MembershipFetchFailed);
            }
            let response = self
                .client
                .get(url.clone())
                .header("Accept", GITHUB_API_ACCEPT)
                .bearer_auth(token.expose_secret())
                .send()
                .await
                .map_err(|_| IdentityError::MembershipFetchFailed)?;
            if !response.status().is_success() {
                return Err(IdentityError::MembershipFetchFailed);
            }
            next = parse_next_link(response.headers());
            let body: serde_json::Value =
                bounded_json(response, IdentityError::InvalidResponse).await?;
            memberships.extend(parse_memberships(&body));
        }
        Ok(memberships)
    }
}

/// Extracts the `rel="next"` URL from a `Link` header, if present.
///
/// Only `https://api.github.com` URLs without userinfo and without a
/// non-default port are accepted; anything else is dropped so a spoofed
/// `Link` header cannot exfiltrate the OAuth bearer token to another
/// host or an internal address.
fn parse_next_link(headers: &HeaderMap) -> Option<Url> {
    let header = headers.get(LINK)?;
    let value = header.to_str().ok()?;
    for part in value.split(',') {
        let part = part.trim();
        if part.contains("rel=\"next\"") || part.contains("rel=next") {
            let start = part.find('<')? + 1;
            let end = part.find('>')?;
            if end <= start {
                continue;
            }
            let url = Url::parse(part.get(start..end)?).ok()?;
            if url.scheme() == "https"
                && url.host_str() == Some("api.github.com")
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none_or(|port| port == 443)
            {
                return Some(url);
            }
            return None;
        }
    }
    None
}

/// Parses a `/user/memberships/orgs` response body into active memberships.
///
/// Items whose `state` is not `"active"` (e.g. `"pending"`) are dropped.
/// Role `"admin"`/`"administrator"` maps to [`ExternalRole::Admin`]; anything
/// else maps to [`ExternalRole::Member`].
#[must_use]
pub fn parse_memberships(body: &serde_json::Value) -> Vec<ExternalMembership> {
    let Some(items) = body.as_array() else {
        return Vec::new();
    };
    let mut memberships = Vec::new();
    for item in items {
        if item.get("state").and_then(serde_json::Value::as_str) != Some("active") {
            continue;
        }
        let org = item.get("organization").unwrap_or(item);
        let Some(name) = org.get("login").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let external_group_id = org
            .get("id")
            .and_then(|id| match id {
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::Object(_) => None,
            })
            .filter(|id| !id.is_empty());
        let Some(external_group_id) = external_group_id else {
            continue;
        };
        let role = match item.get("role").and_then(serde_json::Value::as_str) {
            Some("admin" | "administrator") => ExternalRole::Admin,
            _ => ExternalRole::Member,
        };
        memberships.push(ExternalMembership {
            external_group_id,
            name: name.to_owned(),
            role,
        });
    }
    memberships
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn provider() -> GithubProvider {
        GithubProvider::new(
            "client-id-123".to_owned(),
            SecretString::from("client-secret".to_owned()),
        )
        .expect("build GitHub provider")
    }

    fn link_headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(LINK, value.parse().expect("link header value"));
        headers
    }

    #[test]
    fn parse_next_link_accepts_github_api_url() {
        let headers =
            link_headers("<https://api.github.com/user/memberships/orgs?page=2>; rel=\"next\"");
        let url = parse_next_link(&headers).expect("next link");
        assert_eq!(
            url.query_pairs()
                .find(|(k, _)| k == "page")
                .map(|(_, v)| v.into_owned()),
            Some("2".to_owned())
        );
    }

    #[test]
    fn parse_next_link_rejects_untrusted_urls() {
        for value in [
            "<https://attacker.example/memberships?page=2>; rel=\"next\"",
            "<http://api.github.com/user/memberships/orgs?page=2>; rel=\"next\"",
            "<https://api.github.com:8443/user/memberships/orgs?page=2>; rel=\"next\"",
            "<https://user@api.github.com/user/memberships/orgs?page=2>; rel=\"next\"",
            "<https://api.github.com.evil.example/user/memberships/orgs?page=2>; rel=\"next\"",
        ] {
            assert!(parse_next_link(&link_headers(value)).is_none(), "{value}");
        }
    }

    #[test]
    fn authorize_url_carries_expected_params() {
        let url = provider().authorize_url("state-token", "pkce-challenge");
        assert_eq!(url.origin().ascii_serialization(), "https://github.com");
        assert_eq!(url.path(), "/login/oauth/authorize");
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("client_id").map(String::as_str),
            Some("client-id-123")
        );
        assert_eq!(
            params.get("scope").map(String::as_str),
            Some("read:user read:org")
        );
        assert_eq!(params.get("state").map(String::as_str), Some("state-token"));
        assert_eq!(
            params.get("code_challenge").map(String::as_str),
            Some("pkce-challenge")
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
    }

    #[test]
    fn parse_memberships_filters_pending_and_maps_roles() {
        let body = serde_json::json!([
            {
                "organization": { "id": 111, "login": "acme" },
                "role": "admin",
                "state": "active"
            },
            {
                "organization": { "id": 222, "login": "widgets" },
                "role": "administrator",
                "state": "active"
            },
            {
                "organization": { "id": 333, "login": "gadgets" },
                "role": "member",
                "state": "active"
            },
            {
                "organization": { "id": 444, "login": "pending-org" },
                "role": "admin",
                "state": "pending"
            }
        ]);
        let memberships = parse_memberships(&body);
        assert_eq!(
            memberships,
            vec![
                ExternalMembership {
                    external_group_id: "111".to_owned(),
                    name: "acme".to_owned(),
                    role: ExternalRole::Admin,
                },
                ExternalMembership {
                    external_group_id: "222".to_owned(),
                    name: "widgets".to_owned(),
                    role: ExternalRole::Admin,
                },
                ExternalMembership {
                    external_group_id: "333".to_owned(),
                    name: "gadgets".to_owned(),
                    role: ExternalRole::Member,
                },
            ]
        );
    }

    #[test]
    fn parse_memberships_rejects_non_array() {
        assert_eq!(parse_memberships(&serde_json::json!({})), Vec::new());
        assert_eq!(parse_memberships(&serde_json::Value::Null), Vec::new());
    }
}
