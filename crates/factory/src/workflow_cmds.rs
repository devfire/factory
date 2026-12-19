use anyhow::{Context, Result, bail};
use clap::Subcommand;
use factory_api::client::FactoryClient;
use factory_api::dto::{CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest};
use factory_core::ids::IdempotencyKey;
use std::path::PathBuf;
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::client_cmds::{build_client, read_bounded_workflow_file};

#[derive(Debug, Subcommand)]
pub(crate) enum WorkflowCommand {
    /// List active (non-archived) saved workflows.
    List {
        /// Optional exact workflow name filter.
        #[arg(long)]
        name: Option<String>,
        /// Maximum workflows to return (1..=200).
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Fetch a saved workflow by UUID or active name (optionally a specific revision).
    Get {
        /// Workflow UUID or exact active name.
        target: String,
        /// Revision number to fetch (defaults to latest revision).
        #[arg(long)]
        revision: Option<u32>,
        /// Print raw workflow YAML instead of JSON.
        #[arg(long, default_value_t = false)]
        yaml: bool,
    },
    /// Create a new saved workflow (revision 1) from a YAML file.
    Create {
        /// Path to the workflow DSL YAML file.
        #[arg(long)]
        file: PathBuf,
        /// Optional human-readable description.
        #[arg(long, default_value = "")]
        description: String,
        /// Client idempotency key (generated once if omitted).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Publish a new immutable revision of an existing saved workflow from a YAML file.
    Update {
        /// Workflow UUID or exact active name.
        target: String,
        /// Path to the workflow DSL YAML file.
        #[arg(long)]
        file: PathBuf,
        /// Expected current latest revision for optimistic concurrency (`409` on mismatch).
        #[arg(long)]
        expected_revision: Option<u32>,
        /// Client idempotency key (generated once if omitted).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Archive (soft-delete) a saved workflow, preserving revisions and run lineage.
    #[command(visible_alias = "archive")]
    Delete {
        /// Workflow UUID or exact active name.
        target: String,
    },
    /// List revisions for a saved workflow in descending order.
    Revisions {
        /// Workflow UUID or exact active name.
        target: String,
        /// Maximum revisions to return (1..=200).
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Bind an LLM provider connection to a workflow (tenant admin).
    /// `--provider` accepts a connection UUID, its provider ref
    /// (`<kind>-<12 hex>`, shown in the Web UI), or a kind (`openrouter`)
    /// when exactly one enabled connection of that kind exists.
    BindLlm {
        /// Workflow UUID or exact active name.
        target: String,
        /// LLM provider connection UUID, provider ref, or kind.
        #[arg(long)]
        provider: String,
    },
    /// Unbind an LLM provider connection from a workflow (tenant admin).
    UnbindLlm {
        /// Workflow UUID or exact active name.
        target: String,
        /// LLM provider connection UUID, provider ref, or kind.
        #[arg(long)]
        provider: String,
    },
    /// List a workflow's bound LLM provider connections.
    LlmBindings {
        /// Workflow UUID or exact active name.
        target: String,
    },
}

pub(crate) async fn resolve_workflow_id(client: &FactoryClient, target: &str) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(target) {
        return Ok(id);
    }
    let resp = client
        .list_workflows(Some(target), Some(2))
        .await
        .with_context(|| format!("failed to look up workflow `{target}`"))?;
    match resp.workflows.as_slice() {
        [wf] => Ok(wf.id),
        [] => bail!("no active workflow named `{target}`"),
        _ => bail!("multiple active workflows named `{target}`; pass a UUID instead"),
    }
}

/// Resolves a `--provider` argument (UUID, provider ref, or unique enabled
/// kind) to a connection id in the caller's tenant, listing what exists
/// when the argument matches nothing (or too much).
async fn resolve_llm_provider_id(client: &FactoryClient, provider: &str) -> Result<Uuid> {
    let resp = client
        .list_llm_providers()
        .await
        .context("failed to list LLM provider connections")?;
    let described = resp
        .llm_providers
        .iter()
        .map(|p| {
            format!(
                "{} ({}, {})",
                p.provider_ref,
                p.kind,
                if p.enabled { "enabled" } else { "disabled" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    if let Ok(id) = Uuid::parse_str(provider) {
        return match resp.llm_providers.iter().find(|p| p.id == id) {
            Some(_) => Ok(id),
            None => bail!(
                "no LLM provider connection {id} in this tenant; available: {described}"
            ),
        };
    }
    if let Some(conn) = resp.llm_providers.iter().find(|p| p.provider_ref == provider) {
        return Ok(conn.id);
    }
    let by_kind: Vec<_> = resp
        .llm_providers
        .iter()
        .filter(|p| p.enabled && p.kind.eq_ignore_ascii_case(provider))
        .collect();
    match by_kind.as_slice() {
        [conn] => Ok(conn.id),
        [] => bail!(
            "no enabled LLM provider connection matching `{provider}`; \
             connect one at /ui/llm-providers first. Available: {described}"
        ),
        many => bail!(
            "multiple enabled `{provider}` connections; pass a UUID or provider ref. \
             Matching: {}",
            many.iter()
                .map(|p| p.provider_ref.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn cmd_workflow(api: &ApiClientArgs, sub: WorkflowCommand) -> Result<()> {
    let client = build_client(api)?;
    match sub {
        WorkflowCommand::List { name, limit } => {
            let resp = client
                .list_workflows(name.as_deref(), limit)
                .await
                .context("failed to list workflows")?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WorkflowCommand::Get {
            target,
            revision,
            yaml,
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            if let Some(rev) = revision {
                let resp = client
                    .get_workflow_revision(id, rev)
                    .await
                    .context("failed to fetch workflow revision")?;
                if yaml {
                    print!("{}", resp.workflow_yaml);
                } else {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
            } else {
                let resp = client
                    .get_workflow(id)
                    .await
                    .context("failed to fetch workflow")?;
                if yaml {
                    print!("{}", resp.revision.workflow_yaml);
                } else {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
            }
        }
        WorkflowCommand::Create {
            file,
            description,
            idempotency_key,
        } => {
            let key_raw = idempotency_key.unwrap_or_else(|| format!("wf-create-{}", Uuid::new_v4()));
            let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
            let workflow_yaml = read_bounded_workflow_file(&file)?;
            let resp = client
                .create_workflow(
                    &key,
                    &CreateWorkflowApiRequest {
                        workflow_yaml,
                        description,
                        layout: None,
                    },
                )
                .await
                .context("failed to create workflow")?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WorkflowCommand::Update {
            target,
            file,
            expected_revision,
            idempotency_key,
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let key_raw = idempotency_key.unwrap_or_else(|| format!("wf-rev-{}", Uuid::new_v4()));
            let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
            let workflow_yaml = read_bounded_workflow_file(&file)?;
            let resp = client
                .create_workflow_revision(
                    id,
                    &key,
                    &CreateWorkflowRevisionApiRequest {
                        workflow_yaml,
                        layout: None,
                        expected_revision,
                    },
                )
                .await
                .context("failed to publish workflow revision")?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WorkflowCommand::Delete { target } => {
            let id = resolve_workflow_id(&client, &target).await?;
            client
                .delete_workflow(id)
                .await
                .context("failed to archive workflow")?;
            println!("archived workflow {id}");
        }
        WorkflowCommand::Revisions { target, limit } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let resp = client
                .list_workflow_revisions(id, limit)
                .await
                .context("failed to list workflow revisions")?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WorkflowCommand::BindLlm { target, provider } => {
            let workflow_id = resolve_workflow_id(&client, &target).await?;
            let provider_id = resolve_llm_provider_id(&client, &provider).await?;
            let resp = client
                .bind_workflow_llm_provider(workflow_id, provider_id)
                .await
                .context(
                    "failed to bind LLM provider to workflow (tenant admin required; \
                     one connection per provider kind — unbind the current one first)",
                )?;
            println!(
                "bound {} connection {provider_id} to workflow {workflow_id}",
                resp.kind
            );
        }
        WorkflowCommand::UnbindLlm { target, provider } => {
            let workflow_id = resolve_workflow_id(&client, &target).await?;
            let provider_id = resolve_llm_provider_id(&client, &provider).await?;
            client
                .unbind_workflow_llm_provider(workflow_id, provider_id)
                .await
                .context("failed to unbind LLM provider from workflow (tenant admin required)")?;
            println!("unbound connection {provider_id} from workflow {workflow_id}");
        }
        WorkflowCommand::LlmBindings { target } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let resp = client
                .list_workflow_llm_bindings(id)
                .await
                .context("failed to list workflow LLM bindings")?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
    }
    Ok(())
}
