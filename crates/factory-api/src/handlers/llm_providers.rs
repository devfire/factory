//! `/v1/llm-providers` + workflow binding endpoints (issue #52).
//! Tenant always comes from the bearer `AuthContext`; cross-tenant ids
//! 404. Responses are metadata-only — secret material (even ciphertext)
//! never leaves the store layer.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    DisconnectLlmProviderResponse, LlmProviderBindingResponse, LlmProviderListResponse,
    LlmProviderResponse, PatchLlmProviderRequest, ReplaceWorkflowLlmBindingsRequest,
    WorkflowLlmBindingsResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiJson, ApiPath, ApiQuery};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListLlmProvidersQuery {
    /// Only connections whose display name, provider ref or kind is exactly
    /// this.
    pub name: Option<String>,
}

/// List the caller's tenant LLM provider connections (metadata only).
#[utoipa::path(
    get, path = "/v1/llm-providers", tag = "llm-providers",
    security(("bearer" = [])),
    params(ListLlmProvidersQuery),
    responses(
        (status = 200, description = "Own tenant's LLM provider connections (metadata only)", body = LlmProviderListResponse),
    )
)]
pub async fn list_llm_providers(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListLlmProvidersQuery>,
) -> Result<Json<LlmProviderListResponse>, ApiError> {
    let mut conns = state.llm_providers().list(&auth).await?;
    if let Some(name) = &query.name {
        conns.retain(|c| {
            c.display_name == *name || c.kind.as_str() == name || c.provider_ref() == *name
        });
    }
    Ok(Json(LlmProviderListResponse {
        llm_providers: conns.iter().map(LlmProviderResponse::from).collect(),
    }))
}

/// Fetch one connection's metadata in the caller's tenant.
#[utoipa::path(
    get, path = "/v1/llm-providers/{id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "LLM provider connection UUID")),
    responses(
        (status = 200, description = "Connection metadata", body = LlmProviderResponse),
        (status = 404, description = "Connection not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn get_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    let conn = state.llm_providers().get(&auth, id).await?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}

/// Update local policy fields of one connection (admin only).
#[utoipa::path(
    patch, path = "/v1/llm-providers/{id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "LLM provider connection UUID")),
    request_body = PatchLlmProviderRequest,
    responses(
        (status = 200, description = "Updated connection metadata", body = LlmProviderResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Connection not found in caller's tenant", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn patch_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<PatchLlmProviderRequest>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    let conn = state.llm_providers().patch(&auth, id, body.into()).await?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}

/// Disconnect a connection (admin only); surfaces the provider-side
/// revocation instruction.
#[utoipa::path(
    delete, path = "/v1/llm-providers/{id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "LLM provider connection UUID")),
    responses(
        (status = 200, description = "Disconnected; provider-side revocation remains the admin's action", body = DisconnectLlmProviderResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Connection not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn delete_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<DisconnectLlmProviderResponse>, ApiError> {
    let gone = state.llm_providers().disconnect(&auth, id).await?;
    Ok(Json(DisconnectLlmProviderResponse {
        disconnected: true,
        key_label: gone.key_label,
        revoke_instruction: gone.revoke_instruction,
    }))
}

/// List a workflow's LLM bindings in the caller's tenant.
#[utoipa::path(
    get, path = "/v1/workflows/{workflow_id}/llm-providers", tag = "llm-providers",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Workflow LLM bindings", body = WorkflowLlmBindingsResponse),
        (status = 404, description = "Workflow not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn list_workflow_llm_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
) -> Result<Json<WorkflowLlmBindingsResponse>, ApiError> {
    let bindings = state
        .llm_providers()
        .workflow_bindings(&auth, workflow_id)
        .await?;
    Ok(Json(WorkflowLlmBindingsResponse {
        workflow_id,
        bindings: bindings
            .iter()
            .map(LlmProviderBindingResponse::from)
            .collect(),
    }))
}

/// Replace a workflow's whole LLM binding set (admin only).
#[utoipa::path(
    put, path = "/v1/workflows/{workflow_id}/llm-providers", tag = "llm-providers",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    request_body = ReplaceWorkflowLlmBindingsRequest,
    responses(
        (status = 200, description = "Replaced binding set", body = WorkflowLlmBindingsResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or connection not found in caller's tenant", body = ProblemDetails),
        (status = 409, description = "Two connections of the same provider kind", body = ProblemDetails),
        (status = 422, description = "Too many connections", body = ProblemDetails),
    )
)]
pub async fn replace_workflow_llm_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<ReplaceWorkflowLlmBindingsRequest>,
) -> Result<Json<WorkflowLlmBindingsResponse>, ApiError> {
    let bindings = state
        .llm_providers()
        .replace_workflow_bindings(&auth, workflow_id, &body.llm_provider_ids)
        .await?;
    Ok(Json(WorkflowLlmBindingsResponse {
        workflow_id,
        bindings: bindings
            .iter()
            .map(LlmProviderBindingResponse::from)
            .collect(),
    }))
}

/// Bind one connection to a workflow (admin only; supersedes any existing
/// binding of the same kind on this workflow).
#[utoipa::path(
    post, path = "/v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("llm_provider_id" = Uuid, Path, description = "LLM provider connection UUID"),
    ),
    responses(
        (status = 201, description = "Binding created or updated", body = LlmProviderBindingResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or connection not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn bind_workflow_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((workflow_id, llm_provider_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let binding = state
        .llm_providers()
        .bind_workflow(&auth, workflow_id, llm_provider_id)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(LlmProviderBindingResponse::from(&binding)),
    )
        .into_response())
}

/// Unbind one connection from a workflow (admin only, idempotent).
#[utoipa::path(
    delete, path = "/v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("llm_provider_id" = Uuid, Path, description = "LLM provider connection UUID"),
    ),
    responses(
        (status = 204, description = "Unbound (idempotent)"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn unbind_workflow_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((workflow_id, llm_provider_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    state
        .llm_providers()
        .unbind_workflow(&auth, workflow_id, llm_provider_id)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
