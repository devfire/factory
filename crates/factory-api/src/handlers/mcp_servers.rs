//! `/v1/mcp-servers` + workflow MCP binding endpoints. Metadata only.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::McpServerId;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    BindMcpServerRequest, ClearMcpOAuthResponse, CreateMcpServerRequest, DeleteMcpServerResponse,
    McpBindingResponse, McpServerListResponse, McpServerResponse, PatchMcpServerRequest,
    ReplaceWorkflowMcpBindingsRequest, WorkflowMcpBindingsResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiJson, ApiPath, ApiQuery};
use crate::services::mcp_servers::MCP_REVOKE_INSTRUCTION;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListMcpServersQuery {
    /// Only the server with exactly this name.
    pub name: Option<String>,
}

/// Lists MCP servers visible to the authenticated caller.
#[utoipa::path(
    get, path = "/v1/mcp-servers", tag = "mcp-servers",
    security(("bearer" = [])),
    params(ListMcpServersQuery),
    responses(
        (status = 200, description = "Own tenant's MCP servers (metadata only)", body = McpServerListResponse),
    )
)]
pub async fn list_mcp_servers(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListMcpServersQuery>,
) -> Result<Json<McpServerListResponse>, ApiError> {
    let mut rows = state.mcp_servers().list(&auth).await?;
    if let Some(name) = &query.name {
        rows.retain(|row| row.name.as_str() == name);
    }
    Ok(Json(McpServerListResponse {
        mcp_servers: rows.iter().map(McpServerResponse::from).collect(),
    }))
}

/// Creates an MCP server (admin only).
#[utoipa::path(
    post, path = "/v1/mcp-servers", tag = "mcp-servers",
    security(("bearer" = [])),
    request_body = CreateMcpServerRequest,
    responses(
        (status = 201, description = "Created MCP server", body = McpServerResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 409, description = "MCP server name already in use", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<CreateMcpServerRequest>,
) -> Result<Response, ApiError> {
    let row = state.mcp_servers().create(&auth, body.into()).await?;
    Ok((StatusCode::CREATED, Json(McpServerResponse::from(&row))).into_response())
}

/// Gets one MCP server by id.
#[utoipa::path(
    get, path = "/v1/mcp-servers/{id}", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    responses(
        (status = 200, description = "MCP server metadata", body = McpServerResponse),
        (status = 404, description = "MCP server not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn get_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<McpServerResponse>, ApiError> {
    let row = state
        .mcp_servers()
        .get(&auth, McpServerId::from_uuid(id))
        .await?;
    Ok(Json(McpServerResponse::from(&row)))
}

/// Patches one MCP server (admin only).
#[utoipa::path(
    patch, path = "/v1/mcp-servers/{id}", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    request_body = PatchMcpServerRequest,
    responses(
        (status = 200, description = "Updated MCP server", body = McpServerResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "MCP server not found in caller's tenant", body = ProblemDetails),
        (status = 409, description = "MCP server name already in use", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn patch_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<PatchMcpServerRequest>,
) -> Result<Json<McpServerResponse>, ApiError> {
    let row = state
        .mcp_servers()
        .patch(&auth, McpServerId::from_uuid(id), body.into())
        .await?;
    Ok(Json(McpServerResponse::from(&row)))
}

/// Deletes one MCP server (admin only).
#[utoipa::path(
    delete, path = "/v1/mcp-servers/{id}", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    responses(
        (status = 200, description = "Deleted; provider-side revocation remains the admin's action", body = DeleteMcpServerResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "MCP server not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn delete_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<DeleteMcpServerResponse>, ApiError> {
    state
        .mcp_servers()
        .delete(&auth, McpServerId::from_uuid(id))
        .await?;
    Ok(Json(DeleteMcpServerResponse {
        deleted: true,
        revoke_instruction: MCP_REVOKE_INSTRUCTION.to_owned(),
    }))
}

/// Clears stored OAuth tokens for one MCP server (admin only).
#[utoipa::path(
    post, path = "/v1/mcp-servers/{id}/clear-oauth", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    responses(
        (status = 200, description = "Tokens cleared; provider-side revocation remains the admin's action", body = ClearMcpOAuthResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "MCP server not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn clear_mcp_oauth(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ClearMcpOAuthResponse>, ApiError> {
    state
        .mcp_servers()
        .clear_oauth(&auth, McpServerId::from_uuid(id))
        .await?;
    Ok(Json(ClearMcpOAuthResponse {
        cleared: true,
        revoke_instruction: MCP_REVOKE_INSTRUCTION.to_owned(),
    }))
}

/// Lists MCP servers bound to a workflow.
#[utoipa::path(
    get, path = "/v1/workflows/{workflow_id}/mcp-servers", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Workflow MCP bindings", body = WorkflowMcpBindingsResponse),
        (status = 404, description = "Workflow not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn list_workflow_mcp_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
) -> Result<Json<WorkflowMcpBindingsResponse>, ApiError> {
    let bindings = state
        .mcp_servers()
        .workflow_bindings(&auth, workflow_id)
        .await?;
    Ok(Json(WorkflowMcpBindingsResponse {
        workflow_id,
        bindings: bindings.iter().map(McpBindingResponse::from).collect(),
    }))
}

/// Replaces all MCP bindings for a workflow (admin only).
#[utoipa::path(
    put, path = "/v1/workflows/{workflow_id}/mcp-servers", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    request_body = ReplaceWorkflowMcpBindingsRequest,
    responses(
        (status = 200, description = "Replaced binding set", body = WorkflowMcpBindingsResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or MCP server not found in caller's tenant", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn replace_workflow_mcp_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<ReplaceWorkflowMcpBindingsRequest>,
) -> Result<Json<WorkflowMcpBindingsResponse>, ApiError> {
    let bindings = state
        .mcp_servers()
        .replace_workflow_bindings(&auth, workflow_id, &body.into_domain(workflow_id))
        .await?;
    Ok(Json(WorkflowMcpBindingsResponse {
        workflow_id,
        bindings: bindings.iter().map(McpBindingResponse::from).collect(),
    }))
}

/// Binds one MCP server to a workflow (admin only).
#[utoipa::path(
    post, path = "/v1/workflows/{workflow_id}/mcp-servers/{mcp_server_id}", tag = "mcp-servers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("mcp_server_id" = Uuid, Path, description = "MCP server UUID"),
    ),
    request_body = BindMcpServerRequest,
    responses(
        (status = 201, description = "Binding created or updated", body = McpBindingResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or MCP server not found in caller's tenant", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn bind_workflow_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((workflow_id, mcp_server_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(body): ApiJson<BindMcpServerRequest>,
) -> Result<Response, ApiError> {
    let binding = state
        .mcp_servers()
        .bind_workflow(
            &auth,
            workflow_id,
            McpServerId::from_uuid(mcp_server_id),
            body.allowed_tools,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(McpBindingResponse::from(&binding)),
    )
        .into_response())
}

/// Unbinds one MCP server from a workflow (admin only).
#[utoipa::path(
    delete, path = "/v1/workflows/{workflow_id}/mcp-servers/{mcp_server_id}", tag = "mcp-servers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("mcp_server_id" = Uuid, Path, description = "MCP server UUID"),
    ),
    responses(
        (status = 204, description = "Unbound (idempotent)"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn unbind_workflow_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((workflow_id, mcp_server_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    state
        .mcp_servers()
        .unbind_workflow(&auth, workflow_id, McpServerId::from_uuid(mcp_server_id))
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
