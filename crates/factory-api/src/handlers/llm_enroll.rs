//! Federation enrollment endpoint (issue #52 Phase 3): `POST
//! /v1/llm-providers/{kind}/enroll` persists a secret-less connection
//! from validated non-secret config (Bedrock `role_arn`/`region`/
//! `external_id`). Interactive kinds enroll via `/auth/llm/{kind}/connect`
//! and are refused here.

use axum::Json;
use axum::extract::{Extension, Path, State};
use factory_core::identity::AuthContext;
use factory_core::llm_provider::{LlmProviderKind, NewLlmProviderConnection};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::ApiState;
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::ApiJson;
use crate::handlers::llm_providers::LlmProviderResponse;

/// Federation enrollment request: non-secret provider config only.
/// Secret material is never accepted here (relogin/login flows own it).
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollLlmProviderRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    pub config: serde_json::Value,
}

/// Enroll a federation connection (admin only): validates the kind's
/// non-secret config and persists a secret-less connection row. `Bedrock`
/// `config_json` (`role_arn`, `region`, `external_id`?) — an absent
/// `external_id` is Factory-generated here.
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for unknown kinds, `422` when the kind needs an
/// interactive login or the config is invalid.
#[utoipa::path(
    post, path = "/v1/llm-providers/{kind}/enroll", tag = "llm-providers",
    security(("bearer" = [])),
    params(("kind" = String, Path, description = "LLM provider kind (e.g. bedrock)")),
    request_body = EnrollLlmProviderRequest,
    responses(
        (status = 200, description = "Enrolled connection metadata", body = LlmProviderResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Unknown provider kind", body = ProblemDetails),
        (status = 422, description = "Config validation error", body = ProblemDetails),
    )
)]
pub async fn enroll_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(kind): Path<String>,
    ApiJson(body): ApiJson<EnrollLlmProviderRequest>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    auth.require_admin("enrolling LLM provider connections")
        .map_err(|e| ApiError::from_store(e, Some(req_id.clone())))?;
    let kind = LlmProviderKind::parse(&kind).map_err(|_| {
        ApiError::not_found(format!("unknown LLM provider kind `{kind}`"))
            .with_request_id(Some(req_id.clone()))
    })?;
    let enrollment = state.llm_enrollments.get(kind.as_str()).ok_or_else(|| {
        ApiError::not_found(format!("unknown LLM provider kind `{kind}`"))
            .with_request_id(Some(req_id.clone()))
    })?;
    // Interactive kinds enroll via /auth/llm/{kind}/connect, not here.
    if let Ok(callback) = url::Url::parse("https://factory.invalid/auth/llm/callback")
        && enrollment
            .authorize_url(&callback, "state", "challenge", "label")
            .is_some()
    {
        return Err(ApiError::unprocessable(format!(
            "provider kind `{kind}` uses interactive login; use POST /auth/llm/{kind}/connect"
        ))
        .with_request_id(Some(req_id.clone())));
    }
    let mut config = body.config;
    // Bedrock: Factory generates the confused-deputy external_id when
    // the tenant did not supply one (their role trust policy must
    // require the value returned in the enrolled config).
    if kind.as_str() == LlmProviderKind::BEDROCK
        && let Some(object) = config.as_object_mut()
        && !object.contains_key("external_id")
    {
        object.insert(
            "external_id".to_owned(),
            serde_json::Value::String(format!("factory-{}", Uuid::new_v4().simple())),
        );
    }
    enrollment.validate_config(&config).map_err(|e| {
        ApiError::unprocessable(e.to_string()).with_request_id(Some(req_id.clone()))
    })?;
    let display_name = match body.display_name {
        Some(name) if !name.trim().is_empty() && name.len() <= 128 => name,
        Some(_) => {
            return Err(ApiError::unprocessable(
                "display_name must be 1..=128 bytes".to_owned(),
            )
            .with_request_id(Some(req_id.clone())));
        }
        None => format!("{} connection", kind.as_str()),
    };
    let conn = state
        .llm_provider_store
        .insert_connection(
            &auth,
            &NewLlmProviderConnection {
                id: Uuid::new_v4(),
                kind: kind.clone(),
                display_name,
                key_label: None,
                account_label: None,
                config_json: config,
                secret_encrypted: None,
                key_id: None,
                provider_expires_at: None,
            },
            state.clock.now(),
        )
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}
