//! `factory mcp …` commands (tenant-admin MCP server administration).
//!
//! Operator note: for OAuth servers needing a pre-registered client
//! (e.g. GitHub), register a dedicated MCP OAuth App / GitHub App whose
//! single callback URL is exactly `https://<factory>/auth/mcp/callback`.
//! That app is separate from the GitHub identity-login app configured by
//! `FACTORY_GITHUB_CLIENT_ID`/`FACTORY_GITHUB_CLIENT_SECRET` (callback
//! `/auth/github/callback`); do not reuse it. Never retire an HPKE
//! private key from `FACTORY_SECRET_DECRYPTION_KEYS` while any MCP
//! server (or LLM provider) row still references its `key_id` — relogin
//! affected connections under the new serve public key first.

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use factory_api::client::{ClientError, FactoryClient};
use factory_api::dto::{
    CreateMcpServerRequest, McpAuthModeDto, McpTransportDto, PatchMcpServerRequest,
};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json, print_snapshots};

pub(crate) const ALL_TOOLS_NOTICE: &str =
    "All tools (includes any current and future tools exposed by this server)";

#[derive(Debug, Subcommand)]
pub(crate) enum McpCommand {
    /// List tenant MCP servers (metadata only; never token material).
    List {
        /// Keep running and print the list again each time it changes.
        #[arg(long)]
        watch: bool,
    },
    /// Fetch one MCP server by UUID or exact name.
    Get {
        /// MCP server UUID or exact name.
        target: String,
    },
    /// Create a remote MCP server (tenant admin). Transport is remote
    /// `http` (Streamable HTTP) or `sse` (legacy HTTP+SSE) over HTTPS
    /// only — stdio servers are not supported. For `oauth2` servers,
    /// run `factory mcp connect` next; a dedicated MCP OAuth App must
    /// register `https://<factory>/auth/mcp/callback`
    /// exactly (separate from `FACTORY_GITHUB_CLIENT_*` identity login).
    Create {
        /// Server name (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`).
        #[arg(long)]
        name: String,
        /// Remote transport: `http` or `sse`.
        #[arg(long, default_value = "http")]
        transport: McpTransportDto,
        /// HTTPS endpoint URL (no credentials or fragment).
        #[arg(long)]
        endpoint_url: String,
        /// Auth mode: `none` (public) or `oauth2` (OAuth 2.1 + PKCE).
        #[arg(long, default_value = "none")]
        auth_mode: McpAuthModeDto,
        /// OAuth scopes to request at connect time (space-separated).
        #[arg(long)]
        oauth_scopes: Option<String>,
        /// Operator OAuth client profile name from
        /// `FACTORY_MCP_OAUTH_CLIENTS` (required for non-DCR providers
        /// such as GitHub).
        #[arg(long)]
        oauth_client_profile: Option<String>,
    },
    /// Update an MCP server (tenant admin). Changing endpoint, transport,
    /// or OAuth client profile clears stored OAuth tokens and requires
    /// relogin; changing scopes alone takes effect at next relogin.
    Update {
        /// MCP server UUID or exact name.
        target: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        endpoint_url: Option<String>,
        /// Remote transport: `http` or `sse`.
        #[arg(long)]
        transport: Option<McpTransportDto>,
        #[arg(long, conflicts_with = "clear_oauth_scopes")]
        oauth_scopes: Option<String>,
        #[arg(long)]
        clear_oauth_scopes: bool,
        #[arg(long, conflicts_with = "clear_oauth_client_profile")]
        oauth_client_profile: Option<String>,
        #[arg(long)]
        clear_oauth_client_profile: bool,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
    },
    /// Print the URL that connects an `oauth2` server (tenant admin). Open
    /// it in a browser signed in to Factory as the same user and tenant.
    Connect {
        /// MCP server UUID or exact name.
        target: String,
    },
    /// Clear stored OAuth tokens for a server (tenant admin). Factory
    /// clears only its stored copy and does not call provider revocation;
    /// revoke the grant in the provider account if needed.
    ClearOauth {
        /// MCP server UUID or exact name.
        target: String,
    },
    /// Delete an MCP server (tenant admin). In-flight runs snapshotting
    /// it fail closed. Factory does not call provider revocation.
    Delete {
        /// MCP server UUID or exact name.
        target: String,
    },
}

/// Resolves a `--mcp-server`/target argument (UUID or exact name) to a
/// server id in the caller's tenant, listing what exists on no match.
pub(crate) async fn resolve_mcp_server_id(client: &FactoryClient, target: &str) -> Result<Uuid> {
    let found = if let Ok(id) = Uuid::parse_str(target) {
        match client.get_mcp_server(id).await {
            Ok(server) => Some(server.id),
            Err(ClientError::Api { status, .. }) if status.as_u16() == 404 => None,
            Err(err) => return Err(err).context("failed to fetch MCP server"),
        }
    } else {
        client
            .list_mcp_servers(Some(target))
            .await
            .context("failed to list MCP servers")?
            .mcp_servers
            .first()
            .map(|server| server.id)
    };
    if let Some(id) = found {
        return Ok(id);
    }
    let described = client
        .list_mcp_servers(None)
        .await
        .context("failed to list MCP servers")?
        .mcp_servers
        .iter()
        .map(|s| {
            format!(
                "{} ({}, {}, {})",
                s.name,
                s.transport,
                s.auth_mode,
                if s.enabled { "enabled" } else { "disabled" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    bail!(
        "no MCP server `{target}` in this tenant; \
         create one with `factory mcp create` first. Available: {described}"
    )
}

#[allow(clippy::too_many_lines)] // One arm per subcommand.
pub(crate) async fn cmd_mcp(api: &ApiClientArgs, sub: McpCommand) -> Result<()> {
    let client = build_client(api)?;
    match sub {
        McpCommand::List { watch: true } => {
            let stream = client
                .stream_mcp_servers()
                .await
                .context("failed to watch MCP servers")?;
            print_snapshots(stream).await?;
        }
        McpCommand::List { watch: false } => {
            let resp = client
                .list_mcp_servers(None)
                .await
                .context("failed to list MCP servers")?;
            print_json(&resp)?;
        }
        McpCommand::Get { target } => {
            let id = resolve_mcp_server_id(&client, &target).await?;
            let resp = client
                .get_mcp_server(id)
                .await
                .context("failed to fetch MCP server")?;
            print_json(&resp)?;
        }
        McpCommand::Create {
            name,
            transport,
            endpoint_url,
            auth_mode,
            oauth_scopes,
            oauth_client_profile,
        } => {
            let resp = client
                .create_mcp_server(&CreateMcpServerRequest {
                    name,
                    transport,
                    endpoint_url,
                    auth_mode,
                    oauth_scopes,
                    oauth_client_profile,
                })
                .await
                .context("failed to create MCP server (tenant admin required)")?;
            print_json(&resp)?;
        }
        McpCommand::Update {
            target,
            name,
            endpoint_url,
            transport,
            oauth_scopes,
            clear_oauth_scopes,
            oauth_client_profile,
            clear_oauth_client_profile,
            enable,
            disable,
        } => {
            let id = resolve_mcp_server_id(&client, &target).await?;
            let req = PatchMcpServerRequest {
                name,
                endpoint_url,
                transport,
                oauth_client_profile: if clear_oauth_client_profile {
                    Some(None)
                } else {
                    oauth_client_profile.map(Some)
                },
                oauth_scopes: if clear_oauth_scopes {
                    Some(None)
                } else {
                    oauth_scopes.map(Some)
                },
                enabled: match (enable, disable) {
                    (true, false) => Some(true),
                    (false, true) => Some(false),
                    (false, false) => None,
                    (true, true) => unreachable!("clap conflicts_with prevents this"),
                },
            };
            let resp = client
                .patch_mcp_server(id, &req)
                .await
                .context("failed to update MCP server (tenant admin required)")?;
            print_json(&resp)?;
        }
        McpCommand::Connect { target } => {
            let id = resolve_mcp_server_id(&client, &target).await?;
            let resp = client
                .authorize_mcp_server(id)
                .await
                .context("failed to start connecting (tenant admin required)")?;
            print_json(&resp)?;
        }
        McpCommand::ClearOauth { target } => {
            let id = resolve_mcp_server_id(&client, &target).await?;
            let resp = client
                .clear_mcp_oauth(id)
                .await
                .context("failed to clear MCP OAuth tokens (tenant admin required)")?;
            print_json(&resp)?;
        }
        McpCommand::Delete { target } => {
            let id = resolve_mcp_server_id(&client, &target).await?;
            let resp = client
                .delete_mcp_server(id)
                .await
                .context("failed to delete MCP server (tenant admin required)")?;
            print_json(&resp)?;
        }
    }
    Ok(())
}
