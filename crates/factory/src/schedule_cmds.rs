//! CLI subcommands for `/v1/schedules`.

use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use factory_api::client::FactoryClient;
use factory_api::dto::{
    CreateScheduleRequest, MisfirePolicyDto, OverlapPolicyDto, RunLimitsPatchDto,
    UpdateScheduleRequest,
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

impl From<CliOverlap> for OverlapPolicyDto {
    fn from(cli: CliOverlap) -> Self {
        match cli {
            CliOverlap::Skip => Self::Skip,
            CliOverlap::Queue => Self::Queue,
        }
    }
}

impl From<CliMisfire> for MisfirePolicyDto {
    fn from(cli: CliMisfire) -> Self {
        match cli {
            CliMisfire::FireOnce => Self::FireOnce,
            CliMisfire::Skip => Self::Skip,
        }
    }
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
        #[command(flatten)]
        args: UpdateArgs,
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

/// Patch fields of [`ScheduleCommand::Update`].
#[derive(Debug, Args)]
pub(crate) struct UpdateArgs {
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    enabled: Option<bool>,
    #[arg(long)]
    cron: Option<String>,
    /// Git ref the fired runs execute against.
    #[arg(long)]
    target_ref: Option<String>,
    #[arg(long)]
    prompt: Option<String>,
    /// Saved workflow UUID or exact active name.
    #[arg(long)]
    workflow: Option<String>,
    /// Verify command for fired runs; repeat to add more.
    #[arg(long)]
    verify_command: Option<Vec<String>>,
    #[arg(long = "limit-max-transitions")]
    limit_max_transitions: Option<u32>,
    #[arg(long = "limit-max-agent-invocations")]
    limit_max_agent_invocations: Option<u32>,
    #[arg(long = "limit-max-repair-iterations")]
    limit_max_repair_iterations: Option<u32>,
    #[arg(long = "limit-max-cost-micros-usd")]
    limit_max_cost_micros_usd: Option<i64>,
    #[arg(long = "limit-max-active-seconds")]
    limit_max_active_seconds: Option<u64>,
    #[arg(long = "limit-max-wall-clock-seconds")]
    limit_max_wall_clock_seconds: Option<u64>,
    #[arg(long, value_enum)]
    priority: Option<CliPriority>,
    #[arg(long, value_enum)]
    overlap: Option<CliOverlap>,
    #[arg(long, value_enum)]
    misfire: Option<CliMisfire>,
}

async fn update_schedule(client: &FactoryClient, id: Uuid, args: UpdateArgs) -> Result<()> {
    let workflow_id = match args.workflow {
        Some(target) => Some(resolve_workflow_id(client, &target).await?),
        None => None,
    };
    let limits = RunLimitsPatchDto {
        max_transitions: args.limit_max_transitions.map(Some),
        max_agent_invocations: args.limit_max_agent_invocations.map(Some),
        max_repair_iterations: args.limit_max_repair_iterations.map(Some),
        max_cost_micros_usd: args.limit_max_cost_micros_usd.map(Some),
        max_active_seconds: args.limit_max_active_seconds.map(Some),
        max_wall_clock_seconds: args.limit_max_wall_clock_seconds.map(Some),
    };
    let limits = (args.limit_max_transitions.is_some()
        || args.limit_max_agent_invocations.is_some()
        || args.limit_max_repair_iterations.is_some()
        || args.limit_max_cost_micros_usd.is_some()
        || args.limit_max_active_seconds.is_some()
        || args.limit_max_wall_clock_seconds.is_some())
    .then_some(limits);
    let request = UpdateScheduleRequest {
        name: args.name,
        enabled: args.enabled,
        cron_expr: args.cron,
        target_ref: args.target_ref,
        prompt: args.prompt,
        workflow_id,
        verify_command: args.verify_command,
        limits,
        priority: args.priority.map(Into::into),
        overlap_policy: args.overlap.map(Into::into),
        misfire_policy: args.misfire.map(Into::into),
    };
    let schedule = client
        .update_schedule(id, &request)
        .await
        .context("failed to update schedule")?;
    print_json(&schedule)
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
                overlap_policy: overlap.into(),
                misfire_policy: misfire.into(),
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
        ScheduleCommand::Update { id, args } => {
            update_schedule(&client, id, args).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    #[command(name = "factory")]
    struct TestCli {
        #[command(subcommand)]
        command: ScheduleCommand,
    }

    #[test]
    fn update_parses_all_patch_flags() {
        let id = Uuid::new_v4().to_string();
        let cli = TestCli::try_parse_from([
            "factory",
            "update",
            &id,
            "--name",
            "nightly",
            "--overlap",
            "queue",
            "--priority",
            "high",
            "--misfire",
            "skip",
            "--verify-command",
            "cargo test",
            "--verify-command",
            "cargo clippy",
            "--limit-max-transitions",
            "50",
        ])
        .expect("schedule update args should parse");
        let ScheduleCommand::Update {
            args:
                UpdateArgs {
                    name,
                    overlap,
                    priority,
                    misfire,
                    verify_command,
                    limit_max_transitions,
                    ..
                },
            ..
        } = cli.command
        else {
            panic!("expected the Update variant");
        };
        assert_eq!(name.as_deref(), Some("nightly"));
        assert!(matches!(overlap, Some(CliOverlap::Queue)));
        assert!(matches!(priority, Some(CliPriority::High)));
        assert!(matches!(misfire, Some(CliMisfire::Skip)));
        assert_eq!(
            verify_command.as_deref(),
            Some(["cargo test".to_owned(), "cargo clippy".to_owned()].as_slice())
        );
        assert_eq!(limit_max_transitions, Some(50));
        assert_eq!(
            OverlapPolicyDto::from(CliOverlap::Queue),
            OverlapPolicyDto::Queue
        );
    }
}
