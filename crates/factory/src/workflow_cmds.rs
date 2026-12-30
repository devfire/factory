use anyhow::{Context, Result, bail};
use clap::Subcommand;
use factory_api::client::{ClientError, ConvertOutcome, FactoryClient};
use factory_api::dto::{
    ConvertWorkflowApiRequest, CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest,
    McpBindingInput, ReplaceWorkflowLlmBindingsRequest, ReplaceWorkflowMcpBindingsRequest,
    UpdateWorkflowMetadataApiRequest,
};
use std::path::PathBuf;
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::client_cmds::{
    build_client, print_json, print_snapshots, read_bounded_workflow_file, resolve_idempotency_key,
};
use crate::terminal::{print_untrusted, write_untrusted_stderr};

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
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
        /// Keep running and print the list again each time it changes.
        #[arg(long, conflicts_with = "cursor")]
        watch: bool,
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
    /// Change a saved workflow's description (its name is immutable).
    Describe {
        /// Workflow UUID or exact active name.
        target: String,
        #[arg(long)]
        description: String,
    },
    /// Convert a draft between YAML and definition JSON on the server,
    /// printing what could be derived even when it is refused.
    #[command(group(clap::ArgGroup::new("draft").required(true)))]
    Convert {
        /// Workflow YAML file.
        #[arg(long, group = "draft")]
        yaml: Option<PathBuf>,
        /// Workflow definition JSON file.
        #[arg(long, group = "draft")]
        def: Option<PathBuf>,
    },
    /// Show the inline workflow definition recorded under a SHA-256 and the
    /// runs that used it.
    Snapshot {
        /// Canonical SHA-256 (`workflow_sha256` of a run).
        #[arg(value_parser = factory_core::ids::Sha256Hex::parse)]
        sha256: factory_core::ids::Sha256Hex,
        /// Maximum runs to return.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Replace all of a workflow's LLM bindings (tenant admin).
    #[command(group(clap::ArgGroup::new("llm").required(true)))]
    SetLlm {
        /// Workflow UUID or exact active name.
        target: String,
        /// LLM provider connection UUID, provider ref, or kind (repeatable).
        #[arg(long = "provider", group = "llm")]
        providers: Vec<String>,
        /// Remove every binding.
        #[arg(long, group = "llm")]
        clear: bool,
    },
    /// Replace all of a workflow's MCP bindings (tenant admin).
    #[command(group(clap::ArgGroup::new("mcp").required(true)))]
    SetMcp {
        /// Workflow UUID or exact active name.
        target: String,
        /// `SERVER` (all tools) or `SERVER=tool,tool`, by name or UUID
        /// (repeatable).
        #[arg(long = "mcp-server", group = "mcp")]
        servers: Vec<String>,
        /// Remove every binding.
        #[arg(long, group = "mcp")]
        clear: bool,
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
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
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
    /// Bind an MCP server to a workflow (tenant admin), with an optional
    /// `--allowed-tools` ceiling (comma-separated or repeatable). When
    /// `--allowed-tools` is omitted, the binding allows all tools
    /// (includes any current and future tools exposed by this server);
    /// workflow steps may only narrow this ceiling.
    BindMcp {
        /// Workflow UUID or exact active name.
        target: String,
        /// MCP server UUID or exact name.
        #[arg(long = "mcp-server")]
        server: String,
        /// Tool ceiling for this binding (comma-separated or repeatable).
        #[arg(long = "allowed-tools", value_delimiter = ',')]
        allowed_tools: Vec<String>,
    },
    /// Unbind an MCP server from a workflow (tenant admin).
    UnbindMcp {
        /// Workflow UUID or exact active name.
        target: String,
        /// MCP server UUID or exact name.
        #[arg(long = "mcp-server")]
        server: String,
    },
    /// List a workflow's bound MCP servers and their tool ceilings.
    /// A binding without a ceiling allows all tools (includes any
    /// current and future tools exposed by this server).
    McpBindings {
        /// Workflow UUID or exact active name.
        target: String,
    },
}

pub(crate) async fn resolve_workflow_id(client: &FactoryClient, target: &str) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(target) {
        return Ok(id);
    }
    let resp = client
        .list_workflows(Some(target), Some(2), None)
        .await
        .with_context(|| format!("failed to look up workflow `{target}`"))?;
    match resp.workflows.as_slice() {
        [wf] => Ok(wf.id),
        [] => bail!("no active workflow named `{target}`"),
        _ => bail!("multiple active workflows named `{target}`; pass a UUID instead"),
    }
}

/// Resolves a connection argument (UUID, provider ref, kind, or display name)
/// to a connection id in the caller's tenant, listing what exists when it
/// matches nothing. When `enabled_only` is true, kind/display-name lookup
/// considers only enabled connections (UUID and provider ref always match).
pub(crate) async fn resolve_llm_provider_id(
    client: &FactoryClient,
    provider: &str,
    enabled_only: bool,
) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(provider) {
        match client.get_llm_provider(id).await {
            Ok(connection) => return Ok(connection.id),
            Err(ClientError::Api { status, .. }) if status.as_u16() == 404 => {}
            Err(err) => return Err(err).context("failed to fetch the LLM provider connection"),
        }
    } else {
        let matches = client
            .list_llm_providers(Some(provider))
            .await
            .context("failed to list LLM provider connections")?
            .llm_providers;
        if let Some(connection) = matches.iter().find(|p| p.provider_ref == provider) {
            return Ok(connection.id);
        }
        let scope = || matches.iter().filter(|p| !enabled_only || p.enabled);
        let mut candidates: Vec<_> = scope().filter(|p| p.kind == provider).collect();
        if candidates.is_empty() {
            candidates = scope().collect();
        }
        match candidates.as_slice() {
            [connection] => return Ok(connection.id),
            [] => {}
            many => {
                let matching = many
                    .iter()
                    .map(|p| {
                        if enabled_only {
                            p.provider_ref.clone()
                        } else {
                            format!(
                                "{} ({})",
                                p.provider_ref,
                                if p.enabled { "enabled" } else { "disabled" }
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let qualifier = if enabled_only { "enabled " } else { "" };
                bail!(
                    "multiple {qualifier}`{provider}` connections; pass a UUID or provider ref. \
                     Matching: {matching}"
                )
            }
        }
    }
    let described = client
        .list_llm_providers(None)
        .await
        .context("failed to list LLM provider connections")?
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
    let qualifier = if enabled_only { "enabled " } else { "" };
    bail!(
        "no {qualifier}LLM provider connection matching `{provider}`; \
         connect one with `factory llm connect <kind>` first. Available: {described}"
    )
}

/// `NAME_OR_UUID[=tool,tool]`; without `=` the binding allows all tools.
fn parse_mcp_binding(raw: &str) -> (&str, Option<Vec<String>>) {
    match raw.split_once('=') {
        Some((server, tools)) => (server, Some(tools.split(',').map(str::to_owned).collect())),
        None => (raw, None),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn cmd_workflow(api: &ApiClientArgs, sub: WorkflowCommand) -> Result<()> {
    let client = build_client(api)?;
    match sub {
        WorkflowCommand::List {
            name,
            limit,
            watch: true,
            ..
        } => {
            let stream = client
                .stream_workflows(name.as_deref(), limit)
                .await
                .context("failed to watch workflows")?;
            print_snapshots(stream).await?;
        }
        WorkflowCommand::List {
            name,
            limit,
            cursor,
            watch: false,
        } => {
            let resp = client
                .list_workflows(name.as_deref(), limit, cursor.as_deref())
                .await
                .context("failed to list workflows")?;
            print_json(&resp)?;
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
                    print_untrusted(&resp.workflow_yaml)?;
                } else {
                    print_json(&resp)?;
                }
            } else {
                let resp = client
                    .get_workflow(id)
                    .await
                    .context("failed to fetch workflow")?;
                if yaml {
                    print_untrusted(&resp.revision.workflow_yaml)?;
                } else {
                    print_json(&resp)?;
                }
            }
        }
        WorkflowCommand::Create {
            file,
            description,
            idempotency_key,
        } => {
            let key = resolve_idempotency_key(idempotency_key, "wf-create")?;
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
            print_json(&resp)?;
        }
        WorkflowCommand::Update {
            target,
            file,
            expected_revision,
            idempotency_key,
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let key = resolve_idempotency_key(idempotency_key, "wf-rev")?;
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
            print_json(&resp)?;
        }
        WorkflowCommand::Describe {
            target,
            description,
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let resp = client
                .update_workflow(id, &UpdateWorkflowMetadataApiRequest { description })
                .await
                .context("failed to update the workflow")?;
            print_json(&resp)?;
        }
        WorkflowCommand::Convert { yaml, def } => {
            let request = ConvertWorkflowApiRequest {
                yaml: yaml
                    .as_deref()
                    .map(read_bounded_workflow_file)
                    .transpose()?,
                def: def
                    .as_deref()
                    .map(|path| {
                        let text = read_bounded_workflow_file(path)?;
                        serde_json::from_str(&text).context("--def is not valid JSON")
                    })
                    .transpose()?,
            };
            match client
                .convert_workflow(&request)
                .await
                .context("failed to convert the workflow")?
            {
                ConvertOutcome::Converted(converted) => print_json(&converted)?,
                ConvertOutcome::Rejected(problem) => {
                    print_json(&problem)?;
                    bail!("the draft was refused");
                }
            }
        }
        WorkflowCommand::Snapshot { sha256, limit } => {
            let resp = client
                .get_workflow_snapshot(&sha256, limit)
                .await
                .context("failed to fetch the workflow snapshot")?;
            print_json(&resp)?;
        }
        WorkflowCommand::SetLlm {
            target, providers, ..
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let mut llm_provider_ids = Vec::with_capacity(providers.len());
            for provider in &providers {
                llm_provider_ids.push(resolve_llm_provider_id(&client, provider, true).await?);
            }
            let resp = client
                .replace_workflow_llm_bindings(
                    id,
                    &ReplaceWorkflowLlmBindingsRequest { llm_provider_ids },
                )
                .await
                .context("failed to replace LLM bindings (tenant admin required)")?;
            print_json(&resp)?;
        }
        WorkflowCommand::SetMcp {
            target, servers, ..
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let mut bindings = Vec::with_capacity(servers.len());
            for raw in &servers {
                let (server, allowed_tools) = parse_mcp_binding(raw);
                bindings.push(McpBindingInput {
                    mcp_server_id: crate::mcp_cmds::resolve_mcp_server_id(&client, server).await?,
                    allowed_tools,
                });
            }
            let resp = client
                .replace_workflow_mcp_bindings(id, &ReplaceWorkflowMcpBindingsRequest { bindings })
                .await
                .context("failed to replace MCP bindings (tenant admin required)")?;
            print_json(&resp)?;
        }
        WorkflowCommand::Delete { target } => {
            let id = resolve_workflow_id(&client, &target).await?;
            client
                .delete_workflow(id)
                .await
                .context("failed to archive workflow")?;
            print_untrusted(&format!("archived workflow {id}\n"))?;
        }
        WorkflowCommand::Revisions {
            target,
            limit,
            cursor,
        } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let resp = client
                .list_workflow_revisions(id, limit, cursor.as_deref())
                .await
                .context("failed to list workflow revisions")?;
            print_json(&resp)?;
        }
        WorkflowCommand::BindLlm { target, provider } => {
            let workflow_id = resolve_workflow_id(&client, &target).await?;
            let provider_id = resolve_llm_provider_id(&client, &provider, true).await?;
            let resp = client
                .bind_workflow_llm_provider(workflow_id, provider_id)
                .await
                .context("failed to bind LLM provider to workflow (tenant admin required)")?;
            print_untrusted(&format!(
                "bound {} connection {provider_id} to workflow {workflow_id}\n",
                resp.kind
            ))?;
        }
        WorkflowCommand::UnbindLlm { target, provider } => {
            let workflow_id = resolve_workflow_id(&client, &target).await?;
            let provider_id = resolve_llm_provider_id(&client, &provider, false).await?;
            client
                .unbind_workflow_llm_provider(workflow_id, provider_id)
                .await
                .context("failed to unbind LLM provider from workflow (tenant admin required)")?;
            print_untrusted(&format!(
                "unbound connection {provider_id} from workflow {workflow_id}\n"
            ))?;
        }
        WorkflowCommand::LlmBindings { target } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let resp = client
                .list_workflow_llm_bindings(id)
                .await
                .context("failed to list workflow LLM bindings")?;
            print_json(&resp)?;
        }
        WorkflowCommand::BindMcp {
            target,
            server,
            allowed_tools,
        } => {
            let workflow_id = resolve_workflow_id(&client, &target).await?;
            let server_id = crate::mcp_cmds::resolve_mcp_server_id(&client, &server).await?;
            let ceiling = if allowed_tools.is_empty() {
                None
            } else {
                Some(allowed_tools)
            };
            let resp = client
                .bind_workflow_mcp_server(workflow_id, server_id, ceiling)
                .await
                .context("failed to bind MCP server to workflow (tenant admin required)")?;
            print_json(&resp)?;
            if resp.allowed_tools.is_none() {
                eprintln!("{}", crate::mcp_cmds::ALL_TOOLS_NOTICE);
            }
        }
        WorkflowCommand::UnbindMcp { target, server } => {
            let workflow_id = resolve_workflow_id(&client, &target).await?;
            let server_id = crate::mcp_cmds::resolve_mcp_server_id(&client, &server).await?;
            client
                .unbind_workflow_mcp_server(workflow_id, server_id)
                .await
                .context("failed to unbind MCP server from workflow (tenant admin required)")?;
            print_untrusted(&format!(
                "unbound MCP server {server_id} from workflow {workflow_id}\n"
            ))?;
        }
        WorkflowCommand::McpBindings { target } => {
            let id = resolve_workflow_id(&client, &target).await?;
            let resp = client
                .list_workflow_mcp_bindings(id)
                .await
                .context("failed to list workflow MCP bindings")?;
            print_json(&resp)?;
            for binding in &resp.bindings {
                if binding.allowed_tools.is_none() {
                    write_untrusted_stderr(&format!(
                        "{}: {}\n",
                        binding.name,
                        crate::mcp_cmds::ALL_TOOLS_NOTICE
                    ))?;
                }
            }
        }
    }
    Ok(())
}
