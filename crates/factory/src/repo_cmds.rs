//! `factory forge …` and `factory repo …`: GitHub App connections and
//! registered repositories.

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use factory_api::client::FactoryClient;
use factory_api::dto::{
    AuthorizeForgeConnectionRequest, BulkCreateRepositoriesRequest, CreateRepositoryRequest,
    RunAccessDto, RunLimitsApiDto, UpdateRepositoryRequest, WorkflowPolicyDto,
};
use factory_core::model::CostUsd;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::client_cmds::{build_client, print_json};
use crate::workflow_cmds::resolve_workflow_id;

#[derive(Debug, Subcommand)]
pub(crate) enum ForgeCommand {
    /// Print the URL that connects an account's App installation. Open it in a
    /// browser signed in to Factory as the same user and tenant.
    Connect {
        /// GitHub organization or user name.
        account: String,
    },
    /// List connected installations.
    List,
    /// Disconnect an installation and remove its repositories.
    Disconnect { connection_id: Uuid },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum RunAccessArg {
    Members,
    Admins,
}

#[derive(Debug, Args)]
pub(crate) struct SettingsArgs {
    /// Saved workflow (UUID or name) used when a run names none.
    #[arg(long)]
    default_workflow: Option<String>,
    /// `NAME=VALUE` for `command` steps (repeatable; replaces the whole set).
    /// Not for secrets.
    #[arg(long = "env", value_parser = parse_env)]
    environment: Vec<(String, String)>,
    /// Ceiling on each run's cost.
    #[arg(long)]
    max_cost_usd: Option<f64>,
    /// Ceiling on each run's active time.
    #[arg(long)]
    max_active_seconds: Option<u64>,
    /// Who may start runs; admins always may.
    #[arg(long, conflicts_with = "allow_users")]
    run_access: Option<RunAccessArg>,
    /// Let only admins and these member user ids start runs (repeatable).
    #[arg(long = "allow-user")]
    allow_users: Vec<Uuid>,
    /// Refuse inline workflows (`true`) or accept them (`false`).
    #[arg(long)]
    saved_workflows_only: Option<bool>,
    /// Maximum active runs before backlog dispatch pauses (`1..=50`).
    #[arg(long)]
    max_concurrent_runs: Option<u32>,
}

fn parse_env(raw: &str) -> Result<(String, String), String> {
    raw.split_once('=')
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .ok_or_else(|| "expected NAME=VALUE".to_owned())
}

/// The settings the flags name; unnamed ones stay unchanged.
async fn settings(client: &FactoryClient, args: SettingsArgs) -> Result<UpdateRepositoryRequest> {
    let default_workflow_id = match args.default_workflow {
        Some(target) => Some(Some(resolve_workflow_id(client, &target).await?)),
        None => None,
    };
    let max_cost_micros_usd = args
        .max_cost_usd
        .map(|usd| CostUsd::try_from_usd_f64(usd).map(CostUsd::as_micros))
        .transpose()
        .context("invalid --max-cost-usd")?;
    let limits = (max_cost_micros_usd.is_some() || args.max_active_seconds.is_some()).then(|| {
        RunLimitsApiDto {
            max_cost_micros_usd,
            max_active_seconds: args.max_active_seconds,
            ..RunLimitsApiDto::default()
        }
    });
    let run_access = if args.allow_users.is_empty() {
        args.run_access.map(|access| match access {
            RunAccessArg::Members => RunAccessDto::Members {},
            RunAccessArg::Admins => RunAccessDto::Admins {},
        })
    } else {
        Some(RunAccessDto::Users {
            user_ids: args.allow_users.into_iter().collect::<BTreeSet<_>>(),
        })
    };
    Ok(UpdateRepositoryRequest {
        default_workflow_id,
        environment: (!args.environment.is_empty())
            .then(|| args.environment.into_iter().collect::<BTreeMap<_, _>>()),
        limits,
        run_access,
        workflow_policy: args.saved_workflows_only.map(|saved_only| {
            if saved_only {
                WorkflowPolicyDto::SavedOnly
            } else {
                WorkflowPolicyDto::Any
            }
        }),
        max_concurrent_runs: args.max_concurrent_runs,
    })
}

#[derive(Debug, Subcommand)]
pub(crate) enum RepoCommand {
    /// Register a repository of a connected installation. With settings flags
    /// only one name may be given; otherwise registers all names with default
    /// settings.
    Add {
        #[arg(long)]
        connection: Uuid,
        /// Repository name(s), without the owner.
        #[arg(value_name = "NAME")]
        names: Vec<String>,
        #[command(flatten)]
        settings: SettingsArgs,
    },
    /// List repositories a connected installation can reach that are not
    /// registered yet.
    Available {
        #[arg(long)]
        connection: Uuid,
    },
    /// List registered repositories.
    List {
        /// Maximum repositories to return (1..=500).
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Show the commit a ref points at (needs permission to run against the
    /// repository).
    Resolve {
        repository_id: Uuid,
        /// HEAD, a branch or tag name, `refs/heads/...` or `refs/tags/...`.
        git_ref: String,
    },
    /// Show one repository.
    Get { repository_id: Uuid },
    /// Change a repository's settings.
    Update {
        repository_id: Uuid,
        #[command(flatten)]
        settings: SettingsArgs,
        /// Remove the default workflow.
        #[arg(long, conflicts_with = "default_workflow")]
        no_default_workflow: bool,
    },
    /// Remove a repository.
    Remove { repository_id: Uuid },
}

pub(crate) async fn cmd_forge(api: &ApiClientArgs, command: ForgeCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        ForgeCommand::Connect { account } => print_json(
            &client
                .authorize_forge_connection(&AuthorizeForgeConnectionRequest { account })
                .await
                .context("failed to start connecting")?,
        ),
        ForgeCommand::List => print_json(&client.list_forge_connections().await?),
        ForgeCommand::Disconnect { connection_id } => {
            client.delete_forge_connection(connection_id).await?;
            Ok(())
        }
    }
}

pub(crate) async fn cmd_repo(api: &ApiClientArgs, command: RepoCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        RepoCommand::Add {
            connection,
            names,
            settings: args,
        } => {
            if names.is_empty() {
                bail!("at least one repository name is required");
            }
            let UpdateRepositoryRequest {
                default_workflow_id,
                environment,
                limits,
                run_access,
                workflow_policy,
                max_concurrent_runs,
            } = settings(&client, args).await?;
            let has_settings = default_workflow_id.is_some()
                || environment.is_some()
                || limits.is_some()
                || run_access.is_some()
                || workflow_policy.is_some()
                || max_concurrent_runs.is_some();
            if has_settings {
                let [name] = names.as_slice() else {
                    bail!("settings flags apply to a single repository name");
                };
                let request = CreateRepositoryRequest {
                    connection_id: connection,
                    name: name.clone(),
                    default_workflow_id: default_workflow_id.flatten(),
                    environment: environment.unwrap_or_default(),
                    limits,
                    run_access,
                    workflow_policy,
                    max_concurrent_runs,
                };
                print_json(&client.create_repository(&request).await?)
            } else {
                print_json(
                    &client
                        .create_repositories_bulk(&BulkCreateRepositoriesRequest {
                            connection_id: connection,
                            names,
                        })
                        .await?,
                )
            }
        }
        RepoCommand::Available { connection } => {
            print_json(&client.list_available_repositories(connection).await?)
        }
        RepoCommand::List { limit } => print_json(&client.list_repositories(limit).await?),
        RepoCommand::Resolve {
            repository_id,
            git_ref,
        } => print_json(
            &client
                .resolve_repository_ref(repository_id, &git_ref)
                .await?,
        ),
        RepoCommand::Get { repository_id } => {
            print_json(&client.get_repository(repository_id).await?)
        }
        RepoCommand::Update {
            repository_id,
            settings: args,
            no_default_workflow,
        } => {
            let mut request = settings(&client, args).await?;
            if no_default_workflow {
                request.default_workflow_id = Some(None);
            }
            if request.default_workflow_id.is_none()
                && request.environment.is_none()
                && request.limits.is_none()
                && request.run_access.is_none()
                && request.workflow_policy.is_none()
                && request.max_concurrent_runs.is_none()
            {
                bail!("nothing to update");
            }
            print_json(&client.update_repository(repository_id, &request).await?)
        }
        RepoCommand::Remove { repository_id } => {
            client.delete_repository(repository_id).await?;
            Ok(())
        }
    }
}
