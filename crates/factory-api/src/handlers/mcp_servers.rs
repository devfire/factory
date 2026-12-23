//! `/v1/mcp-servers` + workflow MCP binding endpoints. Metadata only.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::mcp::McpServerId;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    BindMcpServerRequest, ClearMcpOAuthResponse, CreateMcpServerRequest, DeleteMcpServerResponse,
    McpBindingResponse, McpServerListResponse, McpServerResponse, PatchMcpServerRequest,
    ReplaceWorkflowMcpBindingsRequest, WorkflowMcpBindingsResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::ApiJson;

const REVOKE: &str = "Factory cleared its stored copy only and did not call provider revocation; revoke the OAuth grant in the provider account if needed";

/// Lists MCP servers visible to the authenticated caller.
///
/// # Errors
/// Returns [`ApiError`] on authentication or store failure.
#[utoipa::path(get, path = "/v1/mcp-servers", tag = "mcp-servers", security(("bearer" = [])),
    responses((status = 200, body = McpServerListResponse), (status = 401, body = ProblemDetails)))]
pub async fn list_mcp_servers(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<McpServerListResponse>, ApiError> {
    let rows = state.mcp_store.list_mcp_servers(&auth).await?;
    Ok(Json(McpServerListResponse {
        mcp_servers: rows.iter().map(McpServerResponse::from).collect(),
    }))
}

/// Creates an MCP server (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, validation, conflict, or store failure.
#[utoipa::path(post, path = "/v1/mcp-servers", tag = "mcp-servers", security(("bearer" = [])),
    request_body = CreateMcpServerRequest,
    responses((status = 201, body = McpServerResponse), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 409, body = ProblemDetails), (status = 422, body = ProblemDetails)))]
pub async fn create_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<CreateMcpServerRequest>,
) -> Result<Response, ApiError> {
    auth.require_admin("creating MCP servers")?;
    let new = body.into_domain()?;
    let row = state
        .mcp_store
        .create_mcp_server(&auth, &new, state.clock.now())
        .await?;
    Ok((StatusCode::CREATED, Json(McpServerResponse::from(&row))).into_response())
}

/// Gets one MCP server by id.
///
/// # Errors
/// Returns [`ApiError`] when unauthenticated, not found, or the store fails.
#[utoipa::path(get, path = "/v1/mcp-servers/{id}", tag = "mcp-servers", security(("bearer" = [])),
    params(("id" = Uuid, Path)), responses((status = 200, body = McpServerResponse), (status = 401, body = ProblemDetails), (status = 404, body = ProblemDetails)))]
pub async fn get_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<McpServerResponse>, ApiError> {
    let row = state
        .mcp_store
        .get_mcp_server(&auth, McpServerId(id))
        .await?
        .ok_or_else(|| ApiError::not_found(format!("MCP server {id} not found")))?;
    Ok(Json(McpServerResponse::from(&row)))
}

/// Patches one MCP server (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, validation, not-found, or store failure.
#[utoipa::path(patch, path = "/v1/mcp-servers/{id}", tag = "mcp-servers", security(("bearer" = [])),
    params(("id" = Uuid, Path)), request_body = PatchMcpServerRequest,
    responses((status = 200, body = McpServerResponse), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 404, body = ProblemDetails), (status = 422, body = ProblemDetails)))]
pub async fn patch_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<PatchMcpServerRequest>,
) -> Result<Json<McpServerResponse>, ApiError> {
    auth.require_admin("updating MCP servers")?;
    let patch = body.into_domain()?;
    let row = state
        .mcp_store
        .patch_mcp_server(&auth, McpServerId(id), &patch, state.clock.now())
        .await?;
    Ok(Json(McpServerResponse::from(&row)))
}

/// Deletes one MCP server (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, not-found, or store failure.
#[utoipa::path(delete, path = "/v1/mcp-servers/{id}", tag = "mcp-servers", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = DeleteMcpServerResponse), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 404, body = ProblemDetails)))]
pub async fn delete_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<DeleteMcpServerResponse>, ApiError> {
    auth.require_admin("deleting MCP servers")?;
    // Existence check gives 404 semantics matching delete_llm_provider.
    state
        .mcp_store
        .get_mcp_server(&auth, McpServerId(id))
        .await?
        .ok_or_else(|| ApiError::not_found(format!("MCP server {id} not found")))?;
    let deleted = state
        .mcp_store
        .delete_mcp_server(&auth, McpServerId(id), state.clock.now())
        .await?;
    Ok(Json(DeleteMcpServerResponse {
        deleted,
        revoke_instruction: REVOKE.to_owned(),
    }))
}

/// Clears stored OAuth tokens for one MCP server (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, not-found, or store failure.
#[utoipa::path(post, path = "/v1/mcp-servers/{id}/clear-oauth", tag = "mcp-servers", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = ClearMcpOAuthResponse), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 404, body = ProblemDetails)))]
pub async fn clear_mcp_oauth(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<ClearMcpOAuthResponse>, ApiError> {
    auth.require_admin("clearing MCP OAuth tokens")?;
    state
        .mcp_store
        .get_mcp_server(&auth, McpServerId(id))
        .await?
        .ok_or_else(|| ApiError::not_found(format!("MCP server {id} not found")))?;
    state
        .mcp_store
        .clear_mcp_oauth_tokens(&auth, McpServerId(id), state.clock.now())
        .await?;
    Ok(Json(ClearMcpOAuthResponse {
        cleared: true,
        revoke_instruction: REVOKE.to_owned(),
    }))
}

/// Lists MCP servers bound to a workflow.
///
/// # Errors
/// Returns [`ApiError`] when unauthenticated, not found, or the store fails.
#[utoipa::path(get, path = "/v1/workflows/{workflow_id}/mcp-servers", tag = "mcp-servers", security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path)), responses((status = 200, body = WorkflowMcpBindingsResponse), (status = 401, body = ProblemDetails), (status = 404, body = ProblemDetails)))]
pub async fn list_workflow_mcp_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(workflow_id): Path<Uuid>,
) -> Result<Json<WorkflowMcpBindingsResponse>, ApiError> {
    let bindings = state
        .mcp_store
        .list_workflow_mcp_bindings(&auth, workflow_id)
        .await?;
    Ok(Json(WorkflowMcpBindingsResponse {
        workflow_id,
        bindings: bindings.iter().map(McpBindingResponse::from).collect(),
    }))
}

/// Replaces all MCP bindings for a workflow (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, validation, not-found, or store failure.
#[utoipa::path(put, path = "/v1/workflows/{workflow_id}/mcp-servers", tag = "mcp-servers", security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path)), request_body = ReplaceWorkflowMcpBindingsRequest,
    responses((status = 200, body = WorkflowMcpBindingsResponse), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 404, body = ProblemDetails), (status = 422, body = ProblemDetails)))]
pub async fn replace_workflow_mcp_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(workflow_id): Path<Uuid>,
    ApiJson(body): ApiJson<ReplaceWorkflowMcpBindingsRequest>,
) -> Result<Json<WorkflowMcpBindingsResponse>, ApiError> {
    auth.require_admin("binding MCP servers to workflows")?;
    body.validate()?;
    let domain = body.into_domain(workflow_id);
    let bindings = state
        .mcp_store
        .replace_workflow_mcp_bindings(&auth, workflow_id, &domain, state.clock.now())
        .await?;
    Ok(Json(WorkflowMcpBindingsResponse {
        workflow_id,
        bindings: bindings.iter().map(McpBindingResponse::from).collect(),
    }))
}

/// Binds one MCP server to a workflow (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, validation, not-found, or store failure.
#[utoipa::path(post, path = "/v1/workflows/{workflow_id}/mcp-servers/{mcp_server_id}", tag = "mcp-servers", security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path), ("mcp_server_id" = Uuid, Path)), request_body = BindMcpServerRequest,
    responses((status = 201, body = McpBindingResponse), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 404, body = ProblemDetails), (status = 422, body = ProblemDetails)))]
pub async fn bind_workflow_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((workflow_id, mcp_server_id)): Path<(Uuid, Uuid)>,
    ApiJson(body): ApiJson<Option<BindMcpServerRequest>>,
) -> Result<Response, ApiError> {
    auth.require_admin("binding MCP servers to workflows")?;
    let body = body.unwrap_or(BindMcpServerRequest {
        allowed_tools: None,
    });
    body.validate()?;
    let binding = state
        .mcp_store
        .bind_workflow_mcp_server(
            &auth,
            workflow_id,
            McpServerId(mcp_server_id),
            body.allowed_tools,
            state.clock.now(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(McpBindingResponse::from(&binding)),
    )
        .into_response())
}

/// Unbinds one MCP server from a workflow (admin only).
///
/// # Errors
/// Returns [`ApiError`] on authorization, not-found, or store failure.
#[utoipa::path(delete, path = "/v1/workflows/{workflow_id}/mcp-servers/{mcp_server_id}", tag = "mcp-servers", security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path), ("mcp_server_id" = Uuid, Path)),
    responses((status = 204, description = "Unbound"), (status = 401, body = ProblemDetails), (status = 403, body = ProblemDetails), (status = 404, body = ProblemDetails)))]
pub async fn unbind_workflow_mcp_server(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((workflow_id, mcp_server_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    auth.require_admin("unbinding MCP servers from workflows")?;
    state
        .mcp_store
        .unbind_workflow_mcp_server(
            &auth,
            workflow_id,
            McpServerId(mcp_server_id),
            state.clock.now(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
