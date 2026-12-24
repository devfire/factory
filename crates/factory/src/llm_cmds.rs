//! `factory llm …`: interactive LLM provider logins.

use anyhow::{Context, Result};
use clap::Subcommand;

use crate::ApiClientArgs;
use crate::client_cmds::{build_client, print_json};
use crate::workflow_cmds::resolve_llm_provider_id;

#[derive(Debug, Subcommand)]
pub(crate) enum LlmCommand {
    /// Print the URL that connects a new provider account. Open it in a
    /// browser signed in to Factory as the same user and tenant.
    Connect {
        /// Provider kind with browser login (e.g. `openrouter`).
        kind: String,
    },
    /// Print the URL that replaces a connection's credential. Open it in a
    /// browser signed in to Factory as the same user and tenant.
    Relogin {
        /// LLM provider connection UUID, provider ref, or kind.
        connection: String,
    },
}

pub(crate) async fn cmd_llm(api: &ApiClientArgs, command: LlmCommand) -> Result<()> {
    let client = build_client(api)?;
    let authorization = match command {
        LlmCommand::Connect { kind } => client.authorize_llm_provider(&kind).await,
        LlmCommand::Relogin { connection } => {
            let id = resolve_llm_provider_id(&client, &connection).await?;
            client.relogin_llm_provider(id).await
        }
    }
    .context("failed to start the provider login (tenant admin required)")?;
    print_json(&authorization)
}
