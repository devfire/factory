//! External integrations the API is wired to: secret sealing, LLM provider
//! enrollment, MCP OAuth and the GitHub App.

use std::sync::Arc;

use anyhow::{Context, Result};
use factory_api::mcp_engine::McpOAuth;
use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::llm_crypto::SecretEncryption;
use factory_core::mcp_oauth::McpOperatorConfig;
use factory_store_pg::PgStore;
use tracing::{info, warn};

use crate::ops::{McpOperatorArgs, ServeArgs};

pub(super) fn secret_sealer(opts: &ServeArgs) -> Result<Option<SecretEncryption>> {
    let secret_encryption_pubkey = opts
        .secret_encryption_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let secret_encryption_key_id = opts
        .secret_encryption_key_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let secret_sealer = match (secret_encryption_pubkey, secret_encryption_key_id) {
        (Some(pubkey), Some(key_id)) => Some(
            SecretEncryption::from_base64(key_id, pubkey)
                .context("invalid FACTORY_SECRET_ENCRYPTION_PUBKEY/KEY_ID")?,
        ),
        (None, None) => None,
        _ => anyhow::bail!(
            "FACTORY_SECRET_ENCRYPTION_PUBKEY and FACTORY_SECRET_ENCRYPTION_KEY_ID must be set together"
        ),
    };
    if secret_sealer.is_none() {
        warn!("no FACTORY_SECRET_ENCRYPTION_PUBKEY: LLM provider login and MCP OAuth disabled");
    }
    Ok(secret_sealer)
}

pub(super) fn llm_enrollments() -> Result<Arc<factory_core::llm_provider::LlmEnrollmentRegistry>> {
    Ok(Arc::new(
        factory_core::llm_provider::LlmEnrollmentRegistry::new()
            .register(Arc::new(
                factory_api::llm_openrouter::OpenRouterEnrollment::new()?,
            ))
            .register(Arc::new(factory_core::llm_bedrock::BedrockEnrollment)),
    ))
}

pub(super) fn configure_mcp_oauth(mcp: &McpOperatorArgs, store: Arc<PgStore>) -> Result<McpOAuth> {
    // Serve side of the MCP operator config: the private allowlist gates
    // OAuth discovery/exchange egress and the client registry supplies
    // confidential clients at the dedicated `/auth/mcp/callback` (separate
    // from FACTORY_GITHUB_CLIENT_* identity login; secrets are process
    // memory only, never persisted).
    let mcp_config = McpOperatorConfig::parse(
        mcp.mcp_private_allowlist.as_deref(),
        mcp.mcp_oauth_clients.as_ref(),
    )?;
    if !mcp_config.oauth_clients.is_empty() {
        info!(
            "MCP operator OAuth clients configured: register the dedicated MCP OAuth App callback https://<factory>/auth/mcp/callback (separate from the GitHub identity-login app)"
        );
    }
    McpOAuth::new(store, mcp_config).context("invalid MCP OAuth HTTP client configuration")
}

type ConnectedForge = (
    Option<Arc<dyn ForgeConnectApi>>,
    Option<Arc<dyn ForgeIssueApi>>,
);

/// The GitHub App as the server uses it: connecting installations needs its
/// OAuth client, so a configuration without one is an error here.
pub(super) fn connect_github_app() -> Result<ConnectedForge> {
    let Some(app) = crate::ops::worker::configure_github_app()? else {
        return Ok((None, None));
    };
    if !app.can_connect() {
        anyhow::bail!(
            "serve needs FACTORY_GITHUB_APP_CLIENT_ID and FACTORY_GITHUB_APP_CLIENT_SECRET \
             to verify who connects a GitHub App installation"
        );
    }
    let connect: Arc<dyn ForgeConnectApi> = app.clone();
    let issues: Arc<dyn ForgeIssueApi> = app;
    Ok((Some(connect), Some(issues)))
}
