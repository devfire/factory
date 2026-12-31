//! Which LLM provider connections and MCP servers a workflow may use.

use anyhow::{Context, Result};
use factory_api::client::FactoryClient;
use factory_api::dto::{
    McpBindingInput, ReplaceWorkflowLlmBindingsRequest, ReplaceWorkflowMcpBindingsRequest,
};

use crate::cmd_support::{print_json, resolve_llm_provider_id, resolve_workflow_id};
use crate::mcp_cmds::{ALL_TOOLS_NOTICE, resolve_mcp_server_id};
use crate::terminal::{print_untrusted, write_untrusted_stderr};

pub(super) async fn set_llm(
    client: &FactoryClient,
    target: &str,
    providers: &[String],
) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let mut llm_provider_ids = Vec::with_capacity(providers.len());
    for provider in providers {
        llm_provider_ids.push(resolve_llm_provider_id(client, provider, true).await?);
    }
    let resp = client
        .replace_workflow_llm_bindings(id, &ReplaceWorkflowLlmBindingsRequest { llm_provider_ids })
        .await
        .context("failed to replace LLM bindings (tenant admin required)")?;
    print_json(&resp)
}

pub(super) async fn bind_llm(client: &FactoryClient, target: &str, provider: &str) -> Result<()> {
    let workflow_id = resolve_workflow_id(client, target).await?;
    let provider_id = resolve_llm_provider_id(client, provider, true).await?;
    let resp = client
        .bind_workflow_llm_provider(workflow_id, provider_id)
        .await
        .context("failed to bind LLM provider to workflow (tenant admin required)")?;
    print_untrusted(&format!(
        "bound {} connection {provider_id} to workflow {workflow_id}\n",
        resp.kind
    ))?;
    Ok(())
}

pub(super) async fn unbind_llm(client: &FactoryClient, target: &str, provider: &str) -> Result<()> {
    let workflow_id = resolve_workflow_id(client, target).await?;
    let provider_id = resolve_llm_provider_id(client, provider, false).await?;
    client
        .unbind_workflow_llm_provider(workflow_id, provider_id)
        .await
        .context("failed to unbind LLM provider from workflow (tenant admin required)")?;
    print_untrusted(&format!(
        "unbound connection {provider_id} from workflow {workflow_id}\n"
    ))?;
    Ok(())
}

pub(super) async fn llm_bindings(client: &FactoryClient, target: &str) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let resp = client
        .list_workflow_llm_bindings(id)
        .await
        .context("failed to list workflow LLM bindings")?;
    print_json(&resp)
}

/// `NAME_OR_UUID[=tool,tool]`; without `=` the binding allows all tools.
fn parse_mcp_binding(raw: &str) -> (&str, Option<Vec<String>>) {
    match raw.split_once('=') {
        Some((server, tools)) => (server, Some(tools.split(',').map(str::to_owned).collect())),
        None => (raw, None),
    }
}

pub(super) async fn set_mcp(
    client: &FactoryClient,
    target: &str,
    servers: &[String],
) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let mut bindings = Vec::with_capacity(servers.len());
    for raw in servers {
        let (server, allowed_tools) = parse_mcp_binding(raw);
        bindings.push(McpBindingInput {
            mcp_server_id: resolve_mcp_server_id(client, server).await?,
            allowed_tools,
        });
    }
    let resp = client
        .replace_workflow_mcp_bindings(id, &ReplaceWorkflowMcpBindingsRequest { bindings })
        .await
        .context("failed to replace MCP bindings (tenant admin required)")?;
    print_json(&resp)
}

pub(super) async fn bind_mcp(
    client: &FactoryClient,
    target: &str,
    server: &str,
    allowed_tools: Vec<String>,
) -> Result<()> {
    let workflow_id = resolve_workflow_id(client, target).await?;
    let server_id = resolve_mcp_server_id(client, server).await?;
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
        eprintln!("{ALL_TOOLS_NOTICE}");
    }
    Ok(())
}

pub(super) async fn unbind_mcp(client: &FactoryClient, target: &str, server: &str) -> Result<()> {
    let workflow_id = resolve_workflow_id(client, target).await?;
    let server_id = resolve_mcp_server_id(client, server).await?;
    client
        .unbind_workflow_mcp_server(workflow_id, server_id)
        .await
        .context("failed to unbind MCP server from workflow (tenant admin required)")?;
    print_untrusted(&format!(
        "unbound MCP server {server_id} from workflow {workflow_id}\n"
    ))?;
    Ok(())
}

pub(super) async fn mcp_bindings(client: &FactoryClient, target: &str) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let resp = client
        .list_workflow_mcp_bindings(id)
        .await
        .context("failed to list workflow MCP bindings")?;
    print_json(&resp)?;
    for binding in &resp.bindings {
        if binding.allowed_tools.is_none() {
            write_untrusted_stderr(&format!("{}: {ALL_TOOLS_NOTICE}\n", binding.name))?;
        }
    }
    Ok(())
}
