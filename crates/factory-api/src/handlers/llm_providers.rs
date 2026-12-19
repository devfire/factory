//! `/v1/llm-providers` + workflow binding endpoints (issue #52).
//! Tenant always comes from the bearer `AuthContext`; cross-tenant ids
//! 404. Responses are metadata-only — secret material (even ciphertext)
//! never leaves the store layer.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use factory_core::identity::AuthContext;
use factory_core::llm_provider::{
    LlmProviderBinding, LlmProviderConnection, LlmProviderPatch,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::ApiState;
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::ApiJson;

/// Metadata view of one connection. Deliberately has no secret fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LlmProviderResponse {
    pub id: Uuid,
    /// Stable pin for workflow revisions (`llm_provider_ref`): `<kind>-<12 hex of id>`.
    /// Authorization never comes from the ref; tenant scope comes from auth + composite FKs.
    pub provider_ref: String,
    pub tenant_id: Uuid,
    pub kind: String,
    pub display_name: String,
    pub key_label: Option<String>,
    pub account_label: Option<String>,
    /// Non-secret provider config; never carries secret material by construction.
    pub config_json: serde_json::Value,
    pub has_secret: bool,
    pub provider_expires_at: Option<DateTime<Utc>>,
    pub local_expires_at: Option<DateTime<Utc>>,
    pub spend_ceiling_micros_usd: Option<i64>,
    pub spent_micros_usd: i64,
    pub last_validated_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub connected_by_user_id: Option<Uuid>,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&LlmProviderConnection> for LlmProviderResponse {
    fn from(conn: &LlmProviderConnection) -> Self {
        Self {
            id: conn.id,
            provider_ref: conn.provider_ref(),
            tenant_id: conn.tenant_id,
            kind: conn.kind.as_str().to_owned(),
            display_name: conn.display_name.clone(),
            key_label: conn.key_label.clone(),
            account_label: conn.account_label.clone(),
            config_json: conn.config_json.clone(),
            has_secret: conn.has_secret(),
            provider_expires_at: conn.provider_expires_at,
            local_expires_at: conn.local_expires_at,
            spend_ceiling_micros_usd: conn.spend_ceiling_micros_usd,
            spent_micros_usd: conn.spent_micros_usd,
            last_validated_at: conn.last_validated_at,
            enabled: conn.enabled,
            connected_by_user_id: conn.connected_by_user_id,
            created_by_user_id: conn.created_by_user_id,
            created_at: conn.created_at,
            updated_at: conn.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LlmProviderListResponse {
    pub llm_providers: Vec<LlmProviderResponse>,
}

/// Local-policy patch fields only; secret material rotates via relogin.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchLlmProviderRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Present-with-null clears the policy expiry.
    #[serde(default)]
    pub local_expires_at: Option<Option<DateTime<Utc>>>,
    /// Present-with-null clears the spend ceiling.
    #[serde(default)]
    pub spend_ceiling_micros_usd: Option<Option<i64>>,
    /// Non-secret federation config replacement (validated per kind enrollment).
    #[serde(default)]
    pub config_json: Option<serde_json::Value>,
}

impl PatchLlmProviderRequest {
    fn into_domain(self) -> Result<LlmProviderPatch, ApiError> {
        if let Some(name) = &self.display_name
            && (name.trim().is_empty() || name.len() > 128)
        {
            return Err(ApiError::unprocessable(
                "display_name must be 1..=128 bytes".to_owned(),
            ));
        }
        if let Some(Some(ceiling)) = self.spend_ceiling_micros_usd
            && ceiling < 0
        {
            return Err(ApiError::unprocessable(
                "spend_ceiling_micros_usd must be >= 0".to_owned(),
            ));
        }
        Ok(LlmProviderPatch {
            display_name: self.display_name,
            enabled: self.enabled,
            config_json: self.config_json,
            local_expires_at: self.local_expires_at,
            spend_ceiling_micros_usd: self.spend_ceiling_micros_usd,
        })
    }
}

/// Disconnect acknowledgement. Deleting Factory's copy does NOT revoke a
/// standard minted provider key (revocation needs a Provisioning Key);
/// the admin must revoke `key_label` at the provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DisconnectLlmProviderResponse {
    pub disconnected: bool,
    pub key_label: Option<String>,
    pub revoke_instruction: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LlmProviderBindingResponse {
    pub llm_provider_id: Uuid,
    pub kind: String,
}

impl From<&LlmProviderBinding> for LlmProviderBindingResponse {
    fn from(b: &LlmProviderBinding) -> Self {
        Self {
            llm_provider_id: b.llm_provider_id,
            kind: b.kind.as_str().to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WorkflowLlmBindingsResponse {
    pub workflow_id: Uuid,
    pub bindings: Vec<LlmProviderBindingResponse>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceWorkflowLlmBindingsRequest {
    pub llm_provider_ids: Vec<Uuid>,
}

fn store_err(e: factory_core::error::StoreError, req_id: String) -> ApiError {
    ApiError::from_store(e, Some(req_id))
}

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
    Extension(RequestId(req_id)): Extension<RequestId>,
) -> Result<Json<LlmProviderListResponse>, ApiError> {
    let conns = state
        .llm_provider_store
        .list_connections(&auth)
        .await
        .map_err(|e| store_err(e, req_id))?;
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
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(id): Path<Uuid>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    let conn = state
        .llm_provider_store
        .get_connection(&auth, id)
        .await
        .map_err(|e| store_err(e, req_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(format!("LLM provider connection {id} not found"))
                .with_request_id(Some(req_id))
        })?;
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
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<PatchLlmProviderRequest>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    auth.require_admin("updating LLM provider connections")
        .map_err(|e| store_err(e, req_id.clone()))?;
    let patch = body
        .into_domain()
        .map_err(|e| e.with_request_id(Some(req_id.clone())))?;
    // Federation config patches validate against the connection kind's
    // enrollment before anything is persisted.
    if let Some(config) = &patch.config_json {
        let existing = state
            .llm_provider_store
            .get_connection(&auth, id)
            .await
            .map_err(|e| store_err(e, req_id.clone()))?
            .ok_or_else(|| {
                ApiError::not_found(format!("LLM provider connection {id} not found"))
                    .with_request_id(Some(req_id.clone()))
            })?;
        let enrollment = state.llm_enrollments.get(existing.kind.as_str());
        match enrollment {
            Some(enrollment) => enrollment.validate_config(config).map_err(|e| {
                ApiError::unprocessable(e.to_string()).with_request_id(Some(req_id.clone()))
            })?,
            None => {
                return Err(ApiError::unprocessable(format!(
                    "config updates are not supported for provider kind `{}`",
                    existing.kind.as_str()
                ))
                .with_request_id(Some(req_id.clone())));
            }
        }
    }
    let conn = state
        .llm_provider_store
        .patch_connection(&auth, id, &patch, state.clock.now())
        .await
        .map_err(|e| store_err(e, req_id))?;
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
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(id): Path<Uuid>,
) -> Result<Json<DisconnectLlmProviderResponse>, ApiError> {
    auth.require_admin("disconnecting LLM provider connections")
        .map_err(|e| store_err(e, req_id.clone()))?;
    let existing = state
        .llm_provider_store
        .get_connection(&auth, id)
        .await
        .map_err(|e| store_err(e, req_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(format!("LLM provider connection {id} not found"))
                .with_request_id(Some(req_id.clone()))
        })?;
    let deleted = state
        .llm_provider_store
        .delete_connection(&auth, id, state.clock.now())
        .await
        .map_err(|e| store_err(e, req_id))?;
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
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
) -> Result<Json<WorkflowLlmBindingsResponse>, ApiError> {
    let bindings = state
        .llm_provider_store
        .list_workflow_bindings(&auth, workflow_id)
        .await
        .map_err(|e| store_err(e, req_id))?;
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
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
    ApiJson(body): ApiJson<ReplaceWorkflowLlmBindingsRequest>,
) -> Result<Json<WorkflowLlmBindingsResponse>, ApiError> {
    auth.require_admin("binding LLM providers to workflows")
        .map_err(|e| store_err(e, req_id.clone()))?;
    let bindings = state
        .llm_provider_store
        .replace_workflow_bindings(
            &auth,
            workflow_id,
            &body.llm_provider_ids,
            state.clock.now(),
        )
        .await
        .map_err(|e| store_err(e, req_id))?;
    Ok(Json(WorkflowLlmBindingsResponse {
        workflow_id,
        bindings: bindings
            .iter()
            .map(LlmProviderBindingResponse::from)
            .collect(),
    }))
}

/// Bind one connection to a workflow (admin only; ≤1 per kind).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent ids, `409` when the kind is already bound,
/// or the store-mapped status on storage failure.
#[utoipa::path(
    post, path = "/v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}", tag = "llm-providers",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("llm_provider_id" = Uuid, Path, description = "LLM provider connection UUID"),
    ),
    responses(
        (status = 201, description = "Binding created", body = LlmProviderBindingResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow or connection not found in caller's tenant", body = ProblemDetails),
        (status = 409, description = "Kind already bound on this workflow", body = ProblemDetails),
    )
)]
pub async fn bind_workflow_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path((workflow_id, llm_provider_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    auth.require_admin("binding LLM providers to workflows")
        .map_err(|e| store_err(e, req_id.clone()))?;
    let binding = state
        .llm_provider_store
        .bind_workflow_llm_provider(&auth, workflow_id, llm_provider_id, state.clock.now())
        .await
        .map_err(|e| store_err(e, req_id))?;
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
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path((workflow_id, llm_provider_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    auth.require_admin("unbinding LLM providers from workflows")
        .map_err(|e| store_err(e, req_id.clone()))?;
    state
        .llm_provider_store
        .unbind_workflow_llm_provider(&auth, workflow_id, llm_provider_id, state.clock.now())
        .await
        .map_err(|e| store_err(e, req_id))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
