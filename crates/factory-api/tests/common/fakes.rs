//! Stand-ins for the outside services the API calls.

use async_trait::async_trait;
use factory_api::mcp_engine::{McpEngineError, McpOAuthEngine, ResolvedMcpOAuth};
use factory_api::mcp_oauth_client::ExchangedTokens;
use factory_core::forge::{
    ForgeAccountType, ForgeConnectApi, ForgeError, ForgeRepository, RepositoryGrant,
    VerifiedInstallation,
};
use factory_core::ids::CommitSha;
use factory_core::mcp::{McpOAuthMetadata, McpServerRecord};
use secrecy::SecretString;
use url::Url;

pub struct FakeEngine;

#[async_trait]
impl McpOAuthEngine for FakeEngine {
    async fn resolve_plan(
        &self,
        _server: &McpServerRecord,
        _callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, McpEngineError> {
        Ok(ResolvedMcpOAuth {
            authorization_endpoint: "https://auth.example/authorize".to_owned(),
            metadata: McpOAuthMetadata {
                client_id: Some("cid".to_owned()),
                ..serde_json::from_str("{}").unwrap()
            },
        })
    }

    async fn exchange(
        &self,
        _metadata: &McpOAuthMetadata,
        _code: &str,
        _redirect_uri: &str,
        _code_verifier: &str,
        _profile_secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, McpEngineError> {
        Err(McpEngineError::MissingTokenEndpoint)
    }
}

/// `code` "admin" proves admin rights over the account; anything else fails.
#[derive(Debug)]
pub struct FakeForge;

#[async_trait]
impl ForgeConnectApi for FakeForge {
    fn host(&self) -> &'static str {
        "github.com"
    }

    fn app_slug(&self) -> &'static str {
        "factory"
    }

    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url {
        Url::parse_with_params(
            "https://github.com/login/oauth/authorize",
            [("state", state), ("code_challenge", pkce_challenge)],
        )
        .unwrap()
    }

    fn install_url(&self) -> Url {
        Url::parse("https://github.com/apps/factory/installations/new").unwrap()
    }

    async fn verify_installations(
        &self,
        code: &str,
        _pkce_verifier: &str,
    ) -> Result<Vec<VerifiedInstallation>, ForgeError> {
        if code != "admin" {
            return Err(ForgeError::NotAdministrator);
        }
        Ok(vec![VerifiedInstallation {
            installation_id: 42,
            account_id: 7,
            account_login: "acme".to_owned(),
            account_type: ForgeAccountType::Organization,
        }])
    }

    async fn find_repository(
        &self,
        _installation_id: i64,
        owner: &str,
        name: &str,
    ) -> Result<ForgeRepository, ForgeError> {
        if name == "missing" {
            return Err(ForgeError::RepositoryNotAccessible);
        }
        Ok(ForgeRepository {
            forge_repository_id: 1000,
            owner: owner.to_owned(),
            name: name.to_owned(),
            clone_url: format!("https://github.com/{owner}/{name}.git"),
        })
    }

    async fn list_installation_repositories(
        &self,
        installation_id: i64,
    ) -> Result<Vec<ForgeRepository>, ForgeError> {
        // Installation 999 was revoked after connecting.
        if installation_id == 999 {
            return Err(ForgeError::AccessRevoked);
        }
        Ok(vec![ForgeRepository {
            forge_repository_id: 1000,
            owner: "owner".to_owned(),
            name: "listed".to_owned(),
            clone_url: "https://github.com/owner/listed.git".to_owned(),
        }])
    }

    async fn resolve_commit(
        &self,
        grant: &RepositoryGrant,
        reference: &str,
    ) -> Result<CommitSha, ForgeError> {
        assert_eq!(grant.forge_repository_id, 1000);
        match reference {
            // A lookup that never returns.
            "stuck" | "heads/stuck" => std::future::pending().await,
            "revoked" => Err(ForgeError::AccessRevoked),
            "HEAD" | "main" | "heads/main" => Ok(CommitSha::parse(&"a".repeat(40)).unwrap()),
            _ => Err(ForgeError::RefNotFound),
        }
    }
}
