//! MCP server binding rows, editor payload, and bind/unbind form handlers
//! for workflows.

use axum::extract::{Extension, Form, Path, State};
use axum::response::Redirect;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::McpServerId;
use factory_core::mcp::{McpServerRecord, WorkflowMcpBinding};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::super::common::require_csrf;
use crate::WebState;
use crate::auth::CsrfToken;

pub struct McpBindingRow {
    pub server_id: String,
    pub name: String,
    pub ceiling: String,
}

pub struct McpServerOption {
    pub id: String,
    pub name: String,
    pub bound: bool,
    /// Comma-joined current ceiling, prefilled into the bind form so
    /// re-submitting a bound server cannot silently widen it to all tools.
    /// Empty when unbound or when the binding already allows all tools.
    pub allowed_tools: String,
}

pub const ALL_TOOLS_COPY: &str =
    "All tools (includes any current and future tools exposed by this server)";

#[must_use]
pub fn ceiling_copy(allowed_tools: Option<&[String]>) -> String {
    match allowed_tools {
        None => ALL_TOOLS_COPY.to_owned(),
        Some(tools) => tools.join(", "),
    }
}

/// Loads the tenant's MCP servers and the bindings of `workflow_id` (none for
/// an unsaved workflow). Store failures propagate: rendered as empty lists
/// they would tell an admin that nothing is bound.
async fn load_mcp(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Option<Uuid>,
) -> Result<(Vec<WorkflowMcpBinding>, Vec<McpServerRecord>), ApiError> {
    let service = state.api.mcp_servers();
    let bindings = match workflow_id {
        Some(id) => service.workflow_bindings(auth, id).await?,
        None => Vec::new(),
    };
    let servers = service.list(auth).await?;
    Ok((bindings, servers))
}

pub(super) async fn load_mcp_bindings(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Uuid,
) -> Result<(Vec<McpBindingRow>, Vec<McpServerOption>), ApiError> {
    let (bindings, servers) = load_mcp(state, auth, Some(workflow_id)).await?;
    let by_server: std::collections::HashMap<_, String> = bindings
        .iter()
        .map(|b| {
            (
                b.mcp_server_id,
                b.allowed_tools
                    .as_deref()
                    .map_or_else(String::new, |tools| tools.join(", ")),
            )
        })
        .collect();
    let bindings = bindings
        .into_iter()
        .map(|b| McpBindingRow {
            server_id: b.mcp_server_id.to_string(),
            ceiling: ceiling_copy(b.allowed_tools.as_deref()),
            name: b.name,
        })
        .collect();
    let servers = servers
        .iter()
        .map(|s| {
            let bound = by_server.contains_key(&s.id);
            McpServerOption {
                id: s.id.to_string(),
                name: s.name.as_str().to_owned(),
                bound,
                allowed_tools: by_server.get(&s.id).cloned().unwrap_or_default(),
            }
        })
        .collect();
    Ok((bindings, servers))
}

pub(super) async fn editor_mcp_payload(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Option<Uuid>,
) -> Result<Value, ApiError> {
    let (bindings, servers) = load_mcp(state, auth, workflow_id).await?;
    let list: Vec<Value> = servers
        .iter()
        .map(|s| {
            let binding = bindings.iter().find(|b| b.mcp_server_id == s.id);
            json!({
                "id": s.id.to_string(),
                "name": s.name.as_str(),
                "bound": binding.is_some(),
                "binding_allowed_tools": binding.and_then(|b| b.allowed_tools.clone()),
                "ceiling_copy": binding.map_or_else(|| ALL_TOOLS_COPY.to_owned(), |b| ceiling_copy(b.allowed_tools.as_deref())),
            })
        })
        .collect();
    Ok(Value::Array(list))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindMcpForm {
    #[serde(default)]
    csrf_token: String,
    #[serde(default)]
    allowed_tools: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbindMcpForm {
    #[serde(default)]
    csrf_token: String,
}

/// Splits the form's comma-separated ceiling. A blank field means all tools;
/// anything else is a list, which the service rejects if it names none.
fn parse_allowed_tools(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    Some(
        raw.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

/// `POST /ui/workflows/{workflow_id}/mcp-servers/{server_id}/bind` (admin)
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure, invalid tool names, or store failure.
pub async fn bind_workflow_mcp(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path((workflow_id, server_id)): Path<(Uuid, Uuid)>,
    Form(form): Form<BindMcpForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .mcp_servers()
        .bind_workflow(
            &auth,
            workflow_id,
            McpServerId::from_uuid(server_id),
            parse_allowed_tools(form.allowed_tools.as_deref()),
        )
        .await?;
    Ok(Redirect::to(&format!("/ui/workflows/{workflow_id}")))
}

/// `POST /ui/workflows/{workflow_id}/mcp-servers/{server_id}/unbind` (admin)
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure or store failure.
pub async fn unbind_workflow_mcp(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path((workflow_id, server_id)): Path<(Uuid, Uuid)>,
    Form(form): Form<UnbindMcpForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .mcp_servers()
        .unbind_workflow(&auth, workflow_id, McpServerId::from_uuid(server_id))
        .await?;
    Ok(Redirect::to(&format!("/ui/workflows/{workflow_id}")))
}
