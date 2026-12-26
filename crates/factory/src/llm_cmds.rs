//! `factory llm …`: the tenant's LLM provider connections.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use factory_api::dto::{EnrollLlmProviderRequest, PatchLlmProviderRequest};
use factory_core::model::CostUsd;

use crate::ApiClientArgs;
use crate::client_cmds::{build_client, print_json, print_snapshots};
use crate::workflow_cmds::resolve_llm_provider_id;

#[derive(Debug, Args)]
#[group(required = true, multiple = true)]
#[allow(clippy::struct_excessive_bools)] // One per command-line switch.
pub(crate) struct LlmChanges {
    #[arg(long)]
    display_name: Option<String>,
    #[arg(long, conflicts_with = "disable")]
    enable: bool,
    #[arg(long)]
    disable: bool,
    /// Local expiry, RFC 3339 (e.g. `2030-01-01T00:00:00Z`).
    #[arg(long, conflicts_with = "clear_expiry")]
    expires_at: Option<DateTime<Utc>>,
    #[arg(long)]
    clear_expiry: bool,
    #[arg(long, conflicts_with = "clear_spend_ceiling")]
    spend_ceiling_usd: Option<f64>,
    #[arg(long)]
    clear_spend_ceiling: bool,
    /// Replacement non-secret provider config, as a JSON object.
    #[arg(long, value_parser = parse_json)]
    config: Option<serde_json::Value>,
}

fn parse_json(raw: &str) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::from_str(raw)
}

impl LlmChanges {
    fn into_request(self) -> Result<PatchLlmProviderRequest> {
        let spend_ceiling = self
            .spend_ceiling_usd
            .map(|usd| CostUsd::try_from_usd_f64(usd).map(CostUsd::as_micros))
            .transpose()
            .context("invalid --spend-ceiling-usd")?;
        Ok(PatchLlmProviderRequest {
            display_name: self.display_name,
            enabled: (self.enable || self.disable).then_some(self.enable),
            local_expires_at: if self.clear_expiry {
                Some(None)
            } else {
                self.expires_at.map(Some)
            },
            spend_ceiling_micros_usd: if self.clear_spend_ceiling {
                Some(None)
            } else {
                spend_ceiling.map(Some)
            },
            config_json: self.config,
        })
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum LlmCommand {
    /// List connections (metadata only).
    List {
        /// Keep running and print the list again each time it changes.
        #[arg(long)]
        watch: bool,
    },
    /// Show one connection.
    Get {
        /// Connection UUID, provider ref, kind or display name.
        connection: String,
    },
    /// Add a federated connection from non-secret config (tenant admin).
    Enroll {
        /// Provider kind (e.g. `bedrock`).
        kind: String,
        /// Kind-specific settings as a JSON object; never secrets. For
        /// `bedrock`: `{"role_arn": "...", "region": "..."}`.
        #[arg(long, value_parser = parse_json)]
        config: serde_json::Value,
        #[arg(long)]
        display_name: Option<String>,
    },
    /// Change a connection's local policy (tenant admin).
    Update {
        /// Connection UUID, provider ref, kind or display name.
        connection: String,
        #[command(flatten)]
        changes: LlmChanges,
    },
    /// Disconnect a connection (tenant admin). The key stays valid at the
    /// provider until you revoke it there.
    Delete {
        /// Connection UUID, provider ref, kind or display name.
        connection: String,
    },
    /// Print the URL that connects a new provider account. Open it in a
    /// browser signed in to Factory as the same user and tenant.
    Connect {
        /// Provider kind with browser login (e.g. `openrouter`).
        kind: String,
    },
    /// Print the URL that replaces a connection's credential. Open it in a
    /// browser signed in to Factory as the same user and tenant.
    Relogin {
        /// Connection UUID, provider ref, kind or display name.
        connection: String,
    },
}

pub(crate) async fn cmd_llm(api: &ApiClientArgs, command: LlmCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        LlmCommand::List { watch: false } => print_json(&client.list_llm_providers(None).await?),
        LlmCommand::List { watch: true } => {
            print_snapshots(client.stream_llm_providers().await?).await
        }
        LlmCommand::Get { connection } => {
            let id = resolve_llm_provider_id(&client, &connection, false).await?;
            print_json(&client.get_llm_provider(id).await?)
        }
        LlmCommand::Enroll {
            kind,
            config,
            display_name,
        } => {
            if !config.is_object() {
                bail!("--config must be a JSON object");
            }
            let request = EnrollLlmProviderRequest {
                display_name,
                config,
            };
            print_json(
                &client
                    .enroll_llm_provider(&kind, &request)
                    .await
                    .context("failed to enroll the provider (tenant admin required)")?,
            )
        }
        LlmCommand::Update {
            connection,
            changes,
        } => {
            let request = changes.into_request()?;
            let id = resolve_llm_provider_id(&client, &connection, false).await?;
            print_json(
                &client
                    .patch_llm_provider(id, &request)
                    .await
                    .context("failed to update the connection (tenant admin required)")?,
            )
        }
        LlmCommand::Delete { connection } => {
            let id = resolve_llm_provider_id(&client, &connection, false).await?;
            print_json(
                &client
                    .delete_llm_provider(id)
                    .await
                    .context("failed to disconnect (tenant admin required)")?,
            )
        }
        LlmCommand::Connect { kind } => print_json(
            &client
                .authorize_llm_provider(&kind)
                .await
                .context("failed to start the provider login (tenant admin required)")?,
        ),
        LlmCommand::Relogin { connection } => {
            let id = resolve_llm_provider_id(&client, &connection, false).await?;
            print_json(
                &client
                    .relogin_llm_provider(id)
                    .await
                    .context("failed to start the provider login (tenant admin required)")?,
            )
        }
    }
}
