//! CLI subcommands for `/v1/schedules`.

use anyhow::{Context, Result};
use clap::{Subcommand, ValueEnum};
use factory_api::dto::{
    CreateScheduleRequest, MisfirePolicyDto, OverlapPolicyDto, UpdateScheduleRequest,
};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::client_cmds::build_client;
use crate::intake_cmds::CliPriority;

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
        #[arg(long)]
        workflow: Option<Uuid>,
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
    },
    /// Delete a schedule (tenant admin).
    Delete { id: Uuid },
}

pub(crate) async fn cmd_schedule(api: &ApiClientArgs, command: ScheduleCommand) -> Result<()> {
    let client = build_client(api)?;
    let output = match command {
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
            let request = CreateScheduleRequest {
                repository_id: repository,
                name,
                enabled: true,
                cron_expr: cron,
                target_ref,
                prompt,
                workflow_id: workflow,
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
            serde_json::to_string_pretty(&schedule)?
        }
        ScheduleCommand::List { repository, limit } => {
            let list = client
                .list_schedules(repository, limit)
                .await
                .context("failed to list schedules")?;
            serde_json::to_string_pretty(&list)?
        }
        ScheduleCommand::Get { id } => {
            let schedule = client
                .get_schedule(id)
                .await
                .context("failed to get schedule")?;
            serde_json::to_string_pretty(&schedule)?
        }
        ScheduleCommand::Update {
            id,
            enabled,
            cron,
            prompt,
        } => {
            let request = UpdateScheduleRequest {
                enabled,
                cron_expr: cron,
                prompt,
                ..UpdateScheduleRequest::default()
            };
            let schedule = client
                .update_schedule(id, &request)
                .await
                .context("failed to update schedule")?;
            serde_json::to_string_pretty(&schedule)?
        }
        ScheduleCommand::Delete { id } => {
            client
                .delete_schedule(id)
                .await
                .context("failed to delete schedule")?;
            format!("deleted schedule {id}")
        }
    };
    println!("{output}");
    Ok(())
}
