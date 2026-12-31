//! `factory run`: its arguments and the create-run request built from them.

use anyhow::{Context, Result};
use clap::Args;
use factory_api::dto::{CreateRunApiRequest, RunLimitsApiDto};
use factory_core::model::CostUsd;
use std::path::PathBuf;
use uuid::Uuid;

use super::base_commit::{is_full_sha, resolve_base_commit};
use crate::api_args::ApiClientArgs;
use crate::cmd_support::{
    build_client, print_json, read_bounded_workflow_file, resolve_idempotency_key,
    resolve_workflow_id,
};

#[derive(Debug, Args)]
pub(crate) struct RunCmdArgs {
    /// Bare repository URL; reached without any forge credential.
    #[arg(
        long,
        required_unless_present = "repository",
        conflicts_with = "repository"
    )]
    pub repo: Option<String>,
    /// Registered repository UUID (see `factory repo list`); required to
    /// open pull requests.
    #[arg(long)]
    pub repository: Option<Uuid>,
    /// Full commit SHA, or a ref resolved to one before submitting. With
    /// --repository the server resolves HEAD, a branch or tag name, or
    /// `refs/heads/...` / `refs/tags/...` through its GitHub App. With --repo
    /// this machine's git resolves HEAD or `refs/...` (any revision for a
    /// local directory).
    #[arg(long)]
    pub base_commit: String,
    #[arg(long)]
    pub prompt: String,
    /// Saved workflow UUID or exact active name (mutually exclusive with --workflow-name/--workflow-file).
    #[arg(long, conflicts_with_all = ["workflow_name", "workflow_file"])]
    pub workflow: Option<String>,
    /// Optional revision number for --workflow (defaults to latest revision).
    #[arg(long, requires = "workflow")]
    pub workflow_revision: Option<u32>,
    /// Inline workflow name (optional, derived from the YAML `name:` field when
    /// omitted; requires --workflow-file; mutually exclusive with --workflow).
    #[arg(long, requires = "workflow_file")]
    pub workflow_name: Option<String>,
    /// Path to a workflow DSL YAML file (workflow name is derived from the file
    /// unless --workflow-name is given; mutually exclusive with --workflow).
    #[arg(long)]
    pub workflow_file: Option<PathBuf>,
    /// Verification command tokens (e.g. --verify cargo --verify test).
    #[arg(long)]
    pub verify: Vec<String>,
    /// Client idempotency key. Generated once per CLI invocation if omitted;
    /// resumable CI/automation MUST pass `--idempotency-key` explicitly to prevent duplicates across crashes.
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Cost budget for this run. Omitted: the server's default, capped by the
    /// repository's ceiling.
    #[arg(long)]
    pub max_cost_usd: Option<f64>,
    /// Tenant LLM provider connection UUID for an inline run
    /// (repeatable, ≤1 per provider kind; issue #52).
    #[arg(long = "llm-provider-id")]
    pub llm_provider_ids: Vec<Uuid>,
    /// Tenant MCP server name or UUID for an inline run (repeatable;
    /// tenant admin required). Only valid with `--workflow-file`
    /// (inline runs); saved-workflow runs use admin workflow bindings
    /// (`factory workflow bind-mcp`) instead.
    #[arg(long = "mcp-server")]
    pub mcp_servers: Vec<String>,
}

pub(crate) async fn cmd_run(api: &ApiClientArgs, args: RunCmdArgs) -> Result<()> {
    let client = build_client(api)?;
    let key = resolve_idempotency_key(args.idempotency_key, "cli")?;

    if !args.mcp_servers.is_empty() && args.workflow_file.is_none() {
        anyhow::bail!(
            "--mcp-server is only valid for inline runs (--workflow-file); \
             saved-workflow runs use `factory workflow bind-mcp` bindings"
        );
    }
    let mut mcp_server_ids = Vec::with_capacity(args.mcp_servers.len());
    for server in &args.mcp_servers {
        let id = crate::mcp_cmds::resolve_mcp_server_id(&client, server).await?;
        if !mcp_server_ids.contains(&id) {
            mcp_server_ids.push(id);
        }
    }
    let (workflow_id, workflow_revision, workflow_name, workflow_yaml) = match (
        args.workflow,
        args.workflow_revision,
        args.workflow_name,
        args.workflow_file,
    ) {
        (Some(target), rev, None, None) => {
            let id = resolve_workflow_id(&client, &target).await?;
            (Some(id), rev, None, None)
        }
        (None, None, name, Some(file)) => {
            let yaml = read_bounded_workflow_file(&file)?;
            (None, None, name, Some(yaml))
        }
        _ => anyhow::bail!(
            "provide either --workflow <id|name> (with optional --workflow-revision) or --workflow-file <yaml> (with optional --workflow-name)"
        ),
    };
    let base_commit_sha = match (&args.repo, args.repository) {
        (Some(url), _) => resolve_base_commit(url, &args.base_commit)?,
        (None, Some(_)) if is_full_sha(&args.base_commit) => args.base_commit,
        (None, Some(id)) => {
            client
                .resolve_repository_ref(id, &args.base_commit)
                .await
                .with_context(|| format!("failed to resolve --base-commit `{}`", args.base_commit))?
                .base_commit_sha
        }
        (None, None) => anyhow::bail!("provide --repo or --repository"),
    };

    let limits = args
        .max_cost_usd
        .map(|usd| {
            let cost = CostUsd::try_from_usd_f64(usd).context("invalid max_cost_usd")?;
            anyhow::Ok(RunLimitsApiDto {
                max_cost_micros_usd: Some(cost.as_micros()),
                ..RunLimitsApiDto::default()
            })
        })
        .transpose()?;
    let req = CreateRunApiRequest {
        repository_id: args.repository,
        repo_url: args.repo,
        base_commit_sha,
        prompt: args.prompt,
        workflow_id,
        workflow_revision,
        workflow_name,
        workflow_yaml,
        llm_provider_ids: args.llm_provider_ids,
        mcp_server_ids,
        verify_command: args.verify,
        limits,
    };

    let run = client
        .create_run(&key, &req)
        .await
        .context("failed to create run via control-plane API")?;
    print_json(&run)
}
