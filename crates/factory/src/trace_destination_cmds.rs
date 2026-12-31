//! `factory trace destinations …`: where traces are exported.

use anyhow::{Context, Result};
use clap::Subcommand;
use factory_api::dto::{CreateTraceDestinationRequest, UpdateTraceDestinationRequest};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json};
use crate::terminal::print_untrusted;

#[derive(Debug, Subcommand)]
pub(crate) enum TraceDestinationCommand {
    /// List destinations and how delivery to each is going.
    List {
        /// Keep printing the list each time it changes.
        #[arg(long)]
        watch: bool,
    },
    /// Show one destination.
    Show { id: Uuid },
    /// Add a destination (tenant admin). Its endpoint cannot be changed later.
    Create {
        #[arg(long)]
        name: String,
        /// Base https URL of an OTLP/HTTP receiver.
        #[arg(long)]
        endpoint: String,
        /// Also send messages and tool input and output, redacted.
        #[arg(long)]
        capture_content: bool,
        /// Create it without sending anything yet.
        #[arg(long)]
        disabled: bool,
    },
    /// Change a destination (tenant admin).
    Update {
        id: Uuid,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        capture_content: Option<bool>,
        #[arg(long)]
        enabled: Option<bool>,
    },
    /// Delete a destination and its queued exports (tenant admin).
    Delete { id: Uuid },
    /// Queue a destination's dead letters again (tenant admin).
    Requeue { id: Uuid },
    /// Print the Collector configuration that accepts its tokens.
    CollectorConfig { id: Uuid },
}

pub(crate) async fn cmd_trace_destinations(
    api: &ApiClientArgs,
    command: TraceDestinationCommand,
) -> Result<()> {
    let client = build_client(api)?;
    match command {
        TraceDestinationCommand::List { watch: false } => {
            let list = client
                .list_trace_destinations()
                .await
                .context("failed to list trace destinations")?;
            print_json(&list)
        }
        TraceDestinationCommand::List { watch: true } => {
            let mut stream = client
                .stream_trace_destinations()
                .await
                .context("failed to follow trace destinations")?;
            loop {
                print_json(&stream.next().await?)?;
            }
        }
        TraceDestinationCommand::Show { id } => {
            let destination = client
                .get_trace_destination(id)
                .await
                .context("failed to read the trace destination")?;
            print_json(&destination)
        }
        TraceDestinationCommand::Create {
            name,
            endpoint,
            capture_content,
            disabled,
        } => {
            let destination = client
                .create_trace_destination(&CreateTraceDestinationRequest {
                    name,
                    endpoint,
                    capture_content,
                    enabled: !disabled,
                })
                .await
                .context("failed to create the trace destination")?;
            print_json(&destination)
        }
        TraceDestinationCommand::Update {
            id,
            name,
            capture_content,
            enabled,
        } => {
            let destination = client
                .update_trace_destination(
                    id,
                    &UpdateTraceDestinationRequest {
                        name,
                        capture_content,
                        enabled,
                    },
                )
                .await
                .context("failed to update the trace destination")?;
            print_json(&destination)
        }
        TraceDestinationCommand::Delete { id } => {
            client
                .delete_trace_destination(id)
                .await
                .context("failed to delete the trace destination")?;
            Ok(())
        }
        TraceDestinationCommand::Requeue { id } => {
            let requeued = client
                .requeue_trace_exports(id)
                .await
                .context("failed to requeue trace exports")?;
            print_json(&requeued)
        }
        TraceDestinationCommand::CollectorConfig { id } => {
            let destination = client
                .get_trace_destination(id)
                .await
                .context("failed to read the trace destination")?;
            print_untrusted(&destination.collector_config)?;
            Ok(())
        }
    }
}
