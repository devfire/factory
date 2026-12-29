//! CLI subcommands for `/v1/work-items` and `/v1/intake-rules`.

use anyhow::{Context, Result};
use clap::{Subcommand, ValueEnum};
use factory_api::client::FactoryClient;
use factory_api::client_intake::ListWorkItemsParams;
use factory_api::dto::{
    CreateIntakeRuleRequest, CreateWorkItemRequest, TriggerFilterDto, UpdateIntakeRuleRequest,
    UpdateWorkItemRequest, WorkItemStatusDto, WorkPriorityDto,
};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::client_cmds::{build_client, print_json, print_snapshots, resolve_idempotency_key};
use crate::terminal::print_untrusted;
use crate::workflow_cmds::resolve_workflow_id;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliPriority {
    Low,
    Normal,
    High,
    Urgent,
}

impl From<CliPriority> for WorkPriorityDto {
    fn from(p: CliPriority) -> Self {
        match p {
            CliPriority::Low => Self::Low,
            CliPriority::Normal => Self::Normal,
            CliPriority::High => Self::High,
            CliPriority::Urgent => Self::Urgent,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliWorkItemStatus {
    PendingTriage,
    Triaging,
    Queued,
    Running,
    WaitingApproval,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    Declined,
}

impl From<CliWorkItemStatus> for WorkItemStatusDto {
    fn from(s: CliWorkItemStatus) -> Self {
        match s {
            CliWorkItemStatus::PendingTriage => Self::PendingTriage,
            CliWorkItemStatus::Triaging => Self::Triaging,
            CliWorkItemStatus::Queued => Self::Queued,
            CliWorkItemStatus::Running => Self::Running,
            CliWorkItemStatus::WaitingApproval => Self::WaitingApproval,
            CliWorkItemStatus::Succeeded => Self::Succeeded,
            CliWorkItemStatus::Failed => Self::Failed,
            CliWorkItemStatus::TimedOut => Self::TimedOut,
            CliWorkItemStatus::Cancelled => Self::Cancelled,
            CliWorkItemStatus::Declined => Self::Declined,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum WorkItemCommand {
    /// Enqueue a new work item into the prioritised backlog.
    Create {
        #[arg(long)]
        repository: Uuid,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long, default_value = "HEAD")]
        target_ref: String,
        /// Saved workflow UUID or exact active name.
        #[arg(long)]
        workflow: String,
        #[arg(long, value_enum, default_value_t = CliPriority::Normal)]
        priority: CliPriority,
        #[arg(long)]
        dedup_key: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// List work items in the active tenant's backlog.
    List {
        #[arg(long, value_enum)]
        status: Option<CliWorkItemStatus>,
        #[arg(long)]
        repository: Option<Uuid>,
        #[arg(long, value_enum)]
        priority: Option<CliPriority>,
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show a single work item.
    Get { id: Uuid },
    /// Stay connected and print the backlog, or one item, as one JSON object
    /// per line each time it changes.
    Watch {
        /// Watch only this work item.
        #[arg(conflicts_with_all = ["status", "repository", "priority", "limit"])]
        id: Option<Uuid>,
        #[arg(long, value_enum)]
        status: Option<CliWorkItemStatus>,
        #[arg(long)]
        repository: Option<Uuid>,
        #[arg(long, value_enum)]
        priority: Option<CliPriority>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Change a work item's priority.
    Priority {
        id: Uuid,
        #[arg(value_enum)]
        priority: CliPriority,
    },
    /// Cancel a queued or pending-triage work item.
    Cancel { id: Uuid },
    /// Retry a failed, timed-out, or cancelled work item.
    Retry { id: Uuid },
}

#[derive(Debug, Subcommand)]
pub(crate) enum IntakeRuleCommand {
    /// Create a GitHub issue-label intake rule (tenant admin).
    Create {
        #[arg(long)]
        repository: Uuid,
        #[arg(long)]
        name: String,
        /// Trigger on GitHub issue label.
        #[arg(long)]
        label: Option<String>,
        /// Trigger on GitHub issue assignment, optionally only when assigned
        /// to this login (`--on-assign` alone matches any assignee).
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        on_assign: Option<String>,
        /// Trigger on `@bot` comment mention, optionally only for this handle.
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        on_mention: Option<String>,
        /// Saved workflow UUID or exact active name.
        #[arg(long)]
        workflow: String,
        #[arg(long, default_value = "HEAD")]
        target_ref: String,
        #[arg(long, value_enum, default_value_t = CliPriority::Normal)]
        priority: CliPriority,
        #[arg(long, default_value = "")]
        prompt_template: String,
    },
    /// List active intake rules.
    List {
        #[arg(long)]
        repository: Option<Uuid>,
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show one intake rule.
    Get { id: Uuid },
    /// Enable or disable an intake rule (tenant admin).
    SetEnabled {
        id: Uuid,
        #[arg(long, required = true)]
        enabled: Option<bool>,
    },
    /// Change an intake rule (tenant admin); only the given fields change.
    Update {
        id: Uuid,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        enabled: Option<bool>,
        /// Trigger on GitHub issue label.
        #[arg(long)]
        label: Option<String>,
        /// Trigger on GitHub issue assignment, optionally only when assigned
        /// to this login (`--on-assign` alone matches any assignee).
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        on_assign: Option<String>,
        /// Trigger on `@bot` comment mention, optionally only for this handle.
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        on_mention: Option<String>,
        /// Saved workflow UUID or exact active name.
        #[arg(long)]
        workflow: Option<String>,
        #[arg(long)]
        target_ref: Option<String>,
        #[arg(long, value_enum)]
        priority: Option<CliPriority>,
        #[arg(long)]
        prompt_template: Option<String>,
    },
    /// Archive an intake rule (tenant admin).
    Delete { id: Uuid },
}

/// `factory work-item watch`: one item when `id` is given (the filters in
/// `params` are then rejected by argument parsing), else the backlog.
async fn watch_work_items(
    client: &FactoryClient,
    id: Option<Uuid>,
    params: &ListWorkItemsParams,
) -> Result<()> {
    let failed = "failed to watch work items";
    match id {
        Some(id) => print_snapshots(client.stream_work_item(id).await.context(failed)?).await,
        None => print_snapshots(client.stream_work_items(params).await.context(failed)?).await,
    }
}

#[allow(clippy::too_many_lines)] // One flat arm per subcommand.
pub(crate) async fn cmd_work_item(api: &ApiClientArgs, command: WorkItemCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        WorkItemCommand::Create {
            repository,
            title,
            body,
            prompt,
            target_ref,
            workflow,
            priority,
            dedup_key,
            idempotency_key,
        } => {
            let workflow_id = resolve_workflow_id(&client, &workflow).await?;
            let key = resolve_idempotency_key(idempotency_key, "wi-create")?;
            let item = client
                .create_work_item(
                    &key,
                    &CreateWorkItemRequest {
                        repository_id: repository,
                        title,
                        body,
                        prompt,
                        target_ref,
                        workflow_id,
                        verify_command: Vec::new(),
                        limits: None,
                        priority: priority.into(),
                        external_dedup_key: dedup_key,
                    },
                )
                .await
                .context("failed to enqueue work item")?;
            print_json(&item)?;
        }
        WorkItemCommand::List {
            status,
            repository,
            priority,
            limit,
            cursor,
        } => {
            let list = client
                .list_work_items(&ListWorkItemsParams {
                    statuses: status.into_iter().map(Into::into).collect(),
                    repository_id: repository,
                    priority: priority.map(Into::into),
                    limit,
                    cursor,
                })
                .await
                .context("failed to list work items")?;
            print_json(&list)?;
        }
        WorkItemCommand::Get { id } => {
            let item = client
                .get_work_item(id)
                .await
                .context("failed to get work item")?;
            print_json(&item)?;
        }
        WorkItemCommand::Watch {
            id,
            status,
            repository,
            priority,
            limit,
        } => {
            let params = ListWorkItemsParams {
                statuses: status.into_iter().map(Into::into).collect(),
                repository_id: repository,
                priority: priority.map(Into::into),
                limit,
                cursor: None,
            };
            watch_work_items(&client, id, &params).await?;
        }
        WorkItemCommand::Priority { id, priority } => {
            let item = client
                .update_work_item(
                    id,
                    &UpdateWorkItemRequest {
                        priority: Some(priority.into()),
                    },
                )
                .await
                .context("failed to update work item priority")?;
            print_json(&item)?;
        }
        WorkItemCommand::Cancel { id } => {
            let item = client
                .cancel_work_item(id)
                .await
                .context("failed to cancel work item")?;
            print_json(&item)?;
        }
        WorkItemCommand::Retry { id } => {
            let item = client
                .retry_work_item(id)
                .await
                .context("failed to retry work item")?;
            print_json(&item)?;
        }
    }
    Ok(())
}

/// Builds the trigger filter from the `--label` / `--on-assign` /
/// `--on-mention` flags; an empty assignee or handle matches any.
fn trigger_filter(
    label: Option<String>,
    on_assign: Option<String>,
    on_mention: Option<String>,
) -> Result<TriggerFilterDto> {
    let non_empty = |value: String| (!value.is_empty()).then_some(value);
    match (label, on_assign, on_mention) {
        (Some(label), None, None) => Ok(TriggerFilterDto::GithubIssueLabeled { label }),
        (None, Some(assignee), None) => Ok(TriggerFilterDto::GithubIssueAssigned {
            assignee: non_empty(assignee),
        }),
        (None, None, Some(handle)) => Ok(TriggerFilterDto::GithubIssueCommentMention {
            mention_handle: non_empty(handle),
        }),
        _ => anyhow::bail!("specify exactly one of --label, --on-assign, or --on-mention"),
    }
}

#[allow(clippy::too_many_lines)] // One flat arm per subcommand.
pub(crate) async fn cmd_intake_rule(api: &ApiClientArgs, command: IntakeRuleCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        IntakeRuleCommand::Create {
            repository,
            name,
            label,
            on_assign,
            on_mention,
            workflow,
            target_ref,
            priority,
            prompt_template,
        } => {
            let filter = trigger_filter(label, on_assign, on_mention)?;
            let workflow_id = resolve_workflow_id(&client, &workflow).await?;
            let rule = client
                .create_intake_rule(&CreateIntakeRuleRequest {
                    repository_id: repository,
                    name,
                    enabled: true,
                    filter,
                    workflow_id,
                    target_ref,
                    priority: priority.into(),
                    prompt_template,
                    verify_command: Vec::new(),
                    limits: None,
                })
                .await
                .context("failed to create intake rule")?;
            print_json(&rule)?;
        }
        IntakeRuleCommand::List {
            repository,
            limit,
            cursor,
        } => {
            let list = client
                .list_intake_rules(repository, limit, cursor.as_deref())
                .await
                .context("failed to list intake rules")?;
            print_json(&list)?;
        }
        IntakeRuleCommand::Get { id } => {
            let rule = client
                .get_intake_rule(id)
                .await
                .context("failed to get intake rule")?;
            print_json(&rule)?;
        }
        IntakeRuleCommand::SetEnabled { id, enabled } => {
            let rule = client
                .update_intake_rule(
                    id,
                    &UpdateIntakeRuleRequest {
                        enabled: Some(enabled.unwrap_or_default()),
                        ..UpdateIntakeRuleRequest::default()
                    },
                )
                .await
                .context("failed to update intake rule")?;
            print_json(&rule)?;
        }
        IntakeRuleCommand::Update {
            id,
            name,
            enabled,
            label,
            on_assign,
            on_mention,
            workflow,
            target_ref,
            priority,
            prompt_template,
        } => {
            let filter = if label.is_none() && on_assign.is_none() && on_mention.is_none() {
                None
            } else {
                Some(trigger_filter(label, on_assign, on_mention)?)
            };
            let workflow_id = match workflow {
                Some(target) => Some(resolve_workflow_id(&client, &target).await?),
                None => None,
            };
            let rule = client
                .update_intake_rule(
                    id,
                    &UpdateIntakeRuleRequest {
                        name,
                        enabled,
                        filter,
                        workflow_id,
                        target_ref,
                        priority: priority.map(Into::into),
                        prompt_template,
                        ..UpdateIntakeRuleRequest::default()
                    },
                )
                .await
                .context("failed to update intake rule")?;
            print_json(&rule)?;
        }
        IntakeRuleCommand::Delete { id } => {
            client
                .delete_intake_rule(id)
                .await
                .context("failed to archive intake rule")?;
            print_untrusted(&format!("archived intake rule {id}\n"))?;
        }
    }
    Ok(())
}
