//! Federation enrollment endpoint (issue #52 Phase 3): `POST
//! /v1/llm-providers/{kind}/enroll` persists a secret-less connection
//! from validated non-secret config (Bedrock `role_arn`/`region`; the
//! confused-deputy `external_id` is server-generated here and callers
//! may not supply one). Interactive kinds enroll via `/auth/llm/{kind}/connect`
//! and are refused here.

use axum::Json;
use axum::extract::{Extension, State};
use factory_core::identity::AuthContext;
use factory_core::llm_provider::{LlmProviderKind, NewLlmProviderConnection};
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    EnrollLlmProviderRequest, LlmProviderResponse, MAX_DISPLAY_NAME_BYTES, json_contains_nul,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiJson, ApiPath};

/// Enroll a federation connection (admin only): validates the kind's
/// non-secret config and persists a secret-less connection row. `Bedrock`
/// `config_json` (`role_arn`, `region`) — the Bedrock `external_id`
/// is always Factory-generated here; a caller-supplied one is rejected.
#[utoipa::path(
    post, path = "/v1/llm-providers/{kind}/enroll", tag = "llm-providers",
    security(("bearer" = [])),
    params(("kind" = String, Path, description = "LLM provider kind (e.g. bedrock)",
        min_length = 1, max_length = 64, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = EnrollLlmProviderRequest,
    responses(
        (status = 200, description = "Enrolled connection metadata", body = LlmProviderResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Unknown provider kind", body = ProblemDetails),
        (status = 422, description = "Config validation error", body = ProblemDetails),
    )
)]
pub async fn enroll_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(kind): ApiPath<String>,
    ApiJson(body): ApiJson<EnrollLlmProviderRequest>,
) -> Result<Json<LlmProviderResponse>, ApiError> {
    auth.require_admin("enrolling LLM provider connections")?;
    let kind = LlmProviderKind::parse(&kind)
        .map_err(|_| ApiError::not_found(format!("unknown LLM provider kind `{kind}`")))?;
    let enrollment = state
        .llm_enrollments
        .get(kind.as_str())
        .ok_or_else(|| ApiError::not_found(format!("unknown LLM provider kind `{kind}`")))?;
    // Interactive kinds enroll via /auth/llm/{kind}/connect, not here.
    if let Ok(callback) = url::Url::parse("https://factory.invalid/auth/llm/callback")
        && enrollment
            .authorize_url(&callback, "state", "challenge", "label")
            .is_some()
    {
        return Err(ApiError::unprocessable(format!(
            "provider kind `{kind}` uses interactive login; use POST /auth/llm/{kind}/connect"
        )));
    }
    let connection_id = Uuid::new_v4();
    let mut config = body.config;
    if !config.is_object() {
        return Err(ApiError::unprocessable("config must be a JSON object"));
    }
    // Bedrock: the confused-deputy `external_id` is server-owned and
    // bound to `(tenant_id, connection_id)`. A caller-supplied value
    // would let a tenant admin impersonate another connection's
    // `AssumeRole` (cross-tenant role assumption through Factory's
    // shared caller identity), so it is rejected outright and always
    // generated here with high CSPRNG entropy (their role trust policy
    // must require the returned value).
    if kind.as_str() == LlmProviderKind::BEDROCK {
        let Some(object) = config.as_object_mut() else {
            return Err(ApiError::unprocessable(
                "bedrock config must be a JSON object",
            ));
        };
        if object.contains_key("external_id") {
            return Err(ApiError::unprocessable(
                "bedrock `external_id` is server-generated and must not be supplied",
            ));
        }
        object.insert(
            "external_id".to_owned(),
            serde_json::Value::String(factory_core::llm_bedrock::generate_external_id(
                auth.tenant_id,
                connection_id,
            )),
        );
    }
    if json_contains_nul(&config) {
        return Err(ApiError::unprocessable("config must not contain NUL bytes"));
    }
    enrollment
        .validate_config(&config)
        .map_err(|e| ApiError::unprocessable(e.to_string()))?;
    let display_name = match body.display_name {
        Some(name) if name.contains('\0') => {
            return Err(ApiError::unprocessable(
                "display_name must not contain NUL bytes",
            ));
        }
        Some(name) if !name.trim().is_empty() && name.len() <= MAX_DISPLAY_NAME_BYTES => name,
        Some(_) => {
            return Err(ApiError::unprocessable(format!(
                "display_name must be 1..={MAX_DISPLAY_NAME_BYTES} bytes"
            )));
        }
        None => format!("{} connection", kind.as_str()),
    };
    let conn = state
        .llm_provider_store
        .insert_connection(
            &auth,
            &NewLlmProviderConnection {
                id: connection_id,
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
        .await?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}
