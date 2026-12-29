//! CLI subcommands for `/v1/schedules`.

use anyhow::{Context, Result};
use clap::{Subcommand, ValueEnum};
use factory_api::client::FactoryClient;
use factory_api::dto::{
    CreateScheduleRequest, MisfirePolicyDto, OverlapPolicyDto, UpdateScheduleRequest,
};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::client_cmds::{build_client, print_json, print_snapshots};
use crate::intake_cmds::CliPriority;
use crate::terminal::print_untrusted;
use crate::workflow_cmds::resolve_workflow_id;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliOverlap {
    Skip,
    Queue,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliMisfire {
    FireOnce,
    Skip,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ScheduleCommand {
    /// Create a recurring schedule (tenant admin).
    Create {
        #[arg(long)]
        repository: Uuid,
        #[arg(long)]
        name: String,
        /// Five-field UTC cron expression, for example "0 3 * * 1".
        #[arg(long)]
        cron: String,
        #[arg(long)]
        prompt: String,
        /// Saved workflow UUID or exact active name.
        #[arg(long)]
        workflow: String,
        #[arg(long, default_value = "HEAD")]
        target_ref: String,
        #[arg(long, value_enum, default_value_t = CliPriority::Normal)]
        priority: CliPriority,
        #[arg(long, value_enum, default_value_t = CliOverlap::Skip)]
        overlap: CliOverlap,
        #[arg(long, value_enum, default_value_t = CliMisfire::FireOnce)]
        misfire: CliMisfire,
    },
    /// List schedules.
    List {
        #[arg(long)]
        repository: Option<Uuid>,
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
        /// Keep running and print the list again each time it changes.
        #[arg(long, conflicts_with = "cursor")]
        watch: bool,
    },
    /// Show one schedule, including its next firing and last error.
    Get { id: Uuid },
    /// Change a schedule (tenant admin).
    Update {
        id: Uuid,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        cron: Option<String>,
        #[arg(long)]
        prompt: Option<String>,
        /// Saved workflow UUID or exact active name.
        #[arg(long)]
        workflow: Option<String>,
    },
    /// Delete a schedule (tenant admin).
    Delete { id: Uuid },
}

/// One page of schedules, or with `watch` the newest page on every change.
async fn list_schedules(
    client: &FactoryClient,
    repository: Option<Uuid>,
    limit: Option<u32>,
    cursor: Option<String>,
    watch: bool,
) -> Result<()> {
    if watch {
        let stream = client
            .stream_schedules(repository, limit)
            .await
            .context("failed to watch schedules")?;
        return print_snapshots(stream).await;
    }
    let list = client
        .list_schedules(repository, limit, cursor.as_deref())
        .await
        .context("failed to list schedules")?;
    print_json(&list)
}

pub(crate) async fn cmd_schedule(api: &ApiClientArgs, command: ScheduleCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        ScheduleCommand::Create {
            repository,
            name,
            cron,
            prompt,
            workflow,
            target_ref,
            priority,
            overlap,
            misfire,
        } => {
            let workflow_id = resolve_workflow_id(&client, &workflow).await?;
            let request = CreateScheduleRequest {
                repository_id: repository,
                name,
                enabled: true,
                cron_expr: cron,
                target_ref,
                prompt,
                workflow_id,
                verify_command: Vec::new(),
                limits: None,
                priority: priority.into(),
                overlap_policy: match overlap {
                    CliOverlap::Skip => OverlapPolicyDto::Skip,
                    CliOverlap::Queue => OverlapPolicyDto::Queue,
                },
                misfire_policy: match misfire {
                    CliMisfire::FireOnce => MisfirePolicyDto::FireOnce,
                    CliMisfire::Skip => MisfirePolicyDto::Skip,
                },
            };
            let schedule = client
                .create_schedule(&request)
                .await
                .context("failed to create schedule")?;
            print_json(&schedule)?;
        }
        ScheduleCommand::List {
            repository,
            limit,
            cursor,
            watch,
        } => list_schedules(&client, repository, limit, cursor, watch).await?,
        ScheduleCommand::Get { id } => {
            let schedule = client
                .get_schedule(id)
                .await
                .context("failed to get schedule")?;
            print_json(&schedule)?;
        }
        ScheduleCommand::Update {
            id,
            enabled,
            cron,
            prompt,
            workflow,
        } => {
            let workflow_id = match workflow {
                Some(target) => Some(resolve_workflow_id(&client, &target).await?),
                None => None,
            };
            let request = UpdateScheduleRequest {
                enabled,
                cron_expr: cron,
                prompt,
                workflow_id,
                ..UpdateScheduleRequest::default()
            };
            let schedule = client
                .update_schedule(id, &request)
                .await
                .context("failed to update schedule")?;
            print_json(&schedule)?;
        }
        ScheduleCommand::Delete { id } => {
            client
                .delete_schedule(id)
                .await
                .context("failed to delete schedule")?;
            print_untrusted(&format!("deleted schedule {id}\n"))?;
        }
    }
    Ok(())
}
