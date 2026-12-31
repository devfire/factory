//! `factory workflow`: the command surface and its dispatch.

mod bindings;
mod definitions;

use anyhow::Result;
use clap::Subcommand;
use std::path::PathBuf;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::build_client;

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

pub(crate) async fn cmd_workflow(api: &ApiClientArgs, sub: WorkflowCommand) -> Result<()> {
    let client = build_client(api)?;
    match sub {
        WorkflowCommand::List {
            name,
            limit,
            watch: true,
            ..
        } => definitions::watch(&client, name.as_deref(), limit).await,
        WorkflowCommand::List {
            name,
            limit,
            cursor,
            watch: false,
        } => definitions::list(&client, name.as_deref(), limit, cursor.as_deref()).await,
        WorkflowCommand::Get {
            target,
            revision,
            yaml,
        } => definitions::get(&client, &target, revision, yaml).await,
        WorkflowCommand::Create {
            file,
            description,
            idempotency_key,
        } => definitions::create(&client, &file, description, idempotency_key).await,
        WorkflowCommand::Update {
            target,
            file,
            expected_revision,
            idempotency_key,
        } => definitions::update(&client, &target, &file, expected_revision, idempotency_key).await,
        WorkflowCommand::Describe {
            target,
            description,
        } => definitions::describe(&client, &target, description).await,
        WorkflowCommand::Convert { yaml, def } => {
            definitions::convert(&client, yaml.as_deref(), def.as_deref()).await
        }
        WorkflowCommand::Snapshot { sha256, limit } => {
            definitions::snapshot(&client, &sha256, limit).await
        }
        WorkflowCommand::Delete { target } => definitions::delete(&client, &target).await,
        WorkflowCommand::Revisions {
            target,
            limit,
            cursor,
        } => definitions::revisions(&client, &target, limit, cursor.as_deref()).await,
        WorkflowCommand::SetLlm {
            target, providers, ..
        } => bindings::set_llm(&client, &target, &providers).await,
        WorkflowCommand::BindLlm { target, provider } => {
            bindings::bind_llm(&client, &target, &provider).await
        }
        WorkflowCommand::UnbindLlm { target, provider } => {
            bindings::unbind_llm(&client, &target, &provider).await
        }
        WorkflowCommand::LlmBindings { target } => bindings::llm_bindings(&client, &target).await,
        WorkflowCommand::SetMcp {
            target, servers, ..
        } => bindings::set_mcp(&client, &target, &servers).await,
        WorkflowCommand::BindMcp {
            target,
            server,
            allowed_tools,
        } => bindings::bind_mcp(&client, &target, &server, allowed_tools).await,
        WorkflowCommand::UnbindMcp { target, server } => {
            bindings::unbind_mcp(&client, &target, &server).await
        }
        WorkflowCommand::McpBindings { target } => bindings::mcp_bindings(&client, &target).await,
    }
}
