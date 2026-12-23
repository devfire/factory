//! `/v1/llm-providers` + workflow binding endpoints (issue #52).
//! Tenant always comes from the bearer `AuthContext`; cross-tenant ids
//! 404. Responses are metadata-only — secret material (even ciphertext)
//! never leaves the store layer.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::llm_provider::LlmProviderKind;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    DisconnectLlmProviderResponse, LlmProviderBindingResponse, LlmProviderListResponse,
    LlmProviderResponse, PatchLlmProviderRequest, ReplaceWorkflowLlmBindingsRequest,
    WorkflowLlmBindingsResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::ApiJson;

/// List the caller's tenant LLM provider connections (metadata only).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, or the store-mapped
/// status on storage failure.
#[utoipa::path(
    get, path = "/v1/llm-providers", tag = "llm-providers",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Own tenant's LLM provider connections (metadata only)", body = LlmProviderListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
    )
)]
pub async fn list_llm_providers(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<LlmProviderListResponse>, ApiError> {
    let conns = state.llm_provider_store.list_connections(&auth).await?;
    Ok(Json(LlmProviderListResponse {
        llm_providers: conns.iter().map(LlmProviderResponse::from).collect(),
    }))
}

/// Fetch one connection's metadata in the caller's tenant.
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `404` for absent or
/// cross-tenant ids, or the store-mapped status on storage failure.
#[utoipa::path(
    get, path = "/v1/llm-providers/{id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "LLM provider connection UUID")),
    responses(
        (status = 200, description = "Connection metadata", body = LlmProviderResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Connection not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn get_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    let conn = state
        .llm_provider_store
        .get_connection(&auth, id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("LLM provider connection {id} not found")))?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}

/// Update local policy fields of one connection (admin only).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent ids, `422` on validation failure, or the
/// store-mapped status on storage failure.
#[utoipa::path(
    patch, path = "/v1/llm-providers/{id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "LLM provider connection UUID")),
    request_body = PatchLlmProviderRequest,
    responses(
        (status = 200, description = "Updated connection metadata", body = LlmProviderResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Connection not found in caller's tenant", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn patch_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<PatchLlmProviderRequest>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    auth.require_admin("updating LLM provider connections")?;
    let mut patch = body.into_domain()?;
    // Federation config patches validate against the connection kind's
    // enrollment before anything is persisted.
    if let Some(config) = patch.config_json.clone() {
        let existing = state
            .llm_provider_store
            .get_connection(&auth, id)
            .await?
            .ok_or_else(|| {
                ApiError::not_found(format!("LLM provider connection {id} not found"))
            })?;
        // Bedrock `external_id` is server-owned: a patch may not
        // change or clear it (that would rebind the connection to a
        // different tenant role's trust, or drop the confused-deputy
        // guard). A patch that omits it inherits the stored value so
        // `role_arn`/`region` can still be updated, and the inherited
        // value is what gets persisted.
        let mut config = config;
        if existing.kind.as_str() == LlmProviderKind::BEDROCK {
            let existing_external_id = existing
                .config_json
                .get("external_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ApiError::unprocessable(
                        "existing bedrock connection is missing a server-generated `external_id`",
                    )
                })?;
            let Some(object) = config.as_object_mut() else {
                return Err(ApiError::unprocessable(
                    "bedrock config must be a JSON object",
                ));
            };
            match object.get("external_id") {
                Some(supplied) if supplied.as_str() == Some(existing_external_id) => {}
                Some(_) => {
                    return Err(ApiError::unprocessable(
                        "bedrock `external_id` is server-generated and cannot be changed",
                    ));
                }
                None => {
                    object.insert(
                        "external_id".to_owned(),
                        serde_json::Value::String(existing_external_id.to_owned()),
                    );
                }
            }
            patch.config_json = Some(config.clone());
        }
        match state.llm_enrollments.get(existing.kind.as_str()) {
            Some(enrollment) => {
                // Interactive (PKCE login) kinds own their connection via
                // relogin; arbitrary config_json must never be persisted
                // for them, even if an enrollment's validate_config
                // permissively accepts it.
                if enrollment.supports_interactive_login() {
                    return Err(ApiError::unprocessable(format!(
                        "config_json updates are not supported for interactive provider kind `{}`",
                        existing.kind.as_str()
                    )));
                }
                enrollment
                    .validate_config(&config)
                    .map_err(|e| ApiError::unprocessable(e.to_string()))?;
            }
            None => {
                return Err(ApiError::unprocessable(format!(
                    "config updates are not supported for provider kind `{}`",
                    existing.kind.as_str()
                )));
            }
        }
    }
    let conn = state
        .llm_provider_store
        .patch_connection(&auth, id, &patch, state.clock.now())
        .await?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}

/// Disconnect a connection (admin only); surfaces the provider-side
/// revocation instruction.
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent ids, or the store-mapped status on failure.
#[utoipa::path(
    delete, path = "/v1/llm-providers/{id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "LLM provider connection UUID")),
    responses(
        (status = 200, description = "Disconnected; provider-side revocation remains the admin's action", body = DisconnectLlmProviderResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Connection not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn delete_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<DisconnectLlmProviderResponse>, ApiError> {
    auth.require_admin("disconnecting LLM provider connections")?;
    let existing = state
        .llm_provider_store
        .get_connection(&auth, id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("LLM provider connection {id} not found")))?;
    let deleted = state
        .llm_provider_store
        .delete_connection(&auth, id, state.clock.now())
        .await?;
    let revoke_instruction = existing.key_label.as_ref().map(|label| {
        format!(
            "Factory deleted its stored copy only; revoke the `{label}` key in your provider account — standard minted keys cannot revoke themselves"
        )
    });
    Ok(Json(DisconnectLlmProviderResponse {
        disconnected: deleted,
        key_label: existing.key_label,
        revoke_instruction,
    }))
}

/// List a workflow's LLM bindings in the caller's tenant.
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `404` for absent or
/// cross-tenant workflows, or the store-mapped status on failure.
#[utoipa::path(
    get, path = "/v1/workflows/{workflow_id}/llm-providers", tag = "llm-providers",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Workflow LLM bindings", body = WorkflowLlmBindingsResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn list_workflow_llm_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(workflow_id): Path<Uuid>,
) -> Result<Json<WorkflowLlmBindingsResponse>, ApiError> {
    let bindings = state
        .llm_provider_store
        .list_workflow_bindings(&auth, workflow_id)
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
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent ids, `409` on duplicate provider kinds, or
/// the store-mapped status on storage failure.
#[utoipa::path(
    put, path = "/v1/workflows/{workflow_id}/llm-providers", tag = "llm-providers",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    request_body = ReplaceWorkflowLlmBindingsRequest,
    responses(
        (status = 200, description = "Replaced binding set", body = WorkflowLlmBindingsResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or connection not found in caller's tenant", body = ProblemDetails),
        (status = 409, description = "Two connections of the same provider kind", body = ProblemDetails),
    )
)]
pub async fn replace_workflow_llm_bindings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(workflow_id): Path<Uuid>,
    ApiJson(body): ApiJson<ReplaceWorkflowLlmBindingsRequest>,
) -> Result<Json<WorkflowLlmBindingsResponse>, ApiError> {
    auth.require_admin("binding LLM providers to workflows")?;
    body.validate_len()?;
    let bindings = state
        .llm_provider_store
        .replace_workflow_bindings(
            &auth,
            workflow_id,
            &body.llm_provider_ids,
            state.clock.now(),
        )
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
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent ids, or the store-mapped status on storage failure.
#[utoipa::path(
    post, path = "/v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("llm_provider_id" = Uuid, Path, description = "LLM provider connection UUID"),
    ),
    responses(
        (status = 201, description = "Binding created or updated", body = LlmProviderBindingResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or connection not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn bind_workflow_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((workflow_id, llm_provider_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    auth.require_admin("binding LLM providers to workflows")?;
    let binding = state
        .llm_provider_store
        .bind_workflow_llm_provider(&auth, workflow_id, llm_provider_id, state.clock.now())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(LlmProviderBindingResponse::from(&binding)),
    )
        .into_response())
}

/// Unbind one connection from a workflow (admin only, idempotent).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent workflows, or the store-mapped status.
#[utoipa::path(
    delete, path = "/v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("llm_provider_id" = Uuid, Path, description = "LLM provider connection UUID"),
    ),
    responses(
        (status = 204, description = "Unbound (idempotent)"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn unbind_workflow_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((workflow_id, llm_provider_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    auth.require_admin("unbinding LLM providers from workflows")?;
    state
        .llm_provider_store
        .unbind_workflow_llm_provider(&auth, workflow_id, llm_provider_id, state.clock.now())
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
