//! Federation enrollment endpoint (issue #52 Phase 3): `POST
//! /v1/llm-providers/{kind}/enroll` persists a secret-less connection
//! from validated non-secret config (Bedrock `role_arn`/`region`; the
//! confused-deputy `external_id` is server-generated here and callers
//! may not supply one). Interactive kinds are refused here: they connect with
//! `POST /v1/llm-providers/{kind}/authorize`, and `.../{id}/relogin` renews
//! them.

use std::net::IpAddr;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use factory_core::identity::AuthContext;
use factory_core::llm_provider::{LlmProviderKind, NewLlmProviderConnection};
use url::Url;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    EnrollLlmProviderRequest, LlmProviderResponse, MAX_DISPLAY_NAME_BYTES,
    OAuthAuthorizationResponse, json_contains_nul,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiJson, ApiPath};
use crate::llm_connect::{self, LoginTarget};
use crate::origin::{MaybeConnectInfo, connect_peer};

/// Where an API-started browser login returns to.
const AFTER_LOGIN: &str = "/ui/llm-providers";

/// The origin a provider should send the browser back to for a flow this API
/// request starts.
pub(super) fn browser_origin(
    state: &ApiState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> Result<Url, ApiError> {
    state
        .origin_policy()
        .api_callback_origin(headers, peer)
        .ok_or_else(|| ApiError::bad_request("cannot determine the callback URL"))
}

/// Start connecting an LLM provider account that logs in interactively (tenant
/// admin only). The browser that opens the returned URL must be signed in to
/// Factory as the same user and tenant.
#[utoipa::path(
    post, path = "/v1/llm-providers/{kind}/authorize", tag = "llm-providers",
    security(("bearer" = [])),
    params(("kind" = String, Path, description = "LLM provider kind (e.g. openrouter)",
        min_length = 1, max_length = 64, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    responses(
        (status = 200, description = "Where to authorize", body = OAuthAuthorizationResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Unknown provider kind", body = ProblemDetails),
        (status = 422, description = "The kind has no interactive login", body = ProblemDetails),
        (status = 503, description = "No encryption key configured", body = ProblemDetails),
    )
)]
pub async fn authorize_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    ApiPath(kind): ApiPath<String>,
) -> Result<Json<OAuthAuthorizationResponse>, ApiError> {
    let origin = browser_origin(&state, &headers, connect_peer(peer))?;
    let target = LoginTarget::Connect { kind: &kind };
    Ok(Json(
        llm_connect::start(&state, &auth, target, &origin, AFTER_LOGIN.to_owned()).await?,
    ))
}

/// Start a new login that replaces the stored credential of one connection
/// (tenant admin only). The browser that opens the returned URL must be signed
/// in to Factory as the same user and tenant.
#[utoipa::path(
    post, path = "/v1/llm-providers/{id}/relogin", tag = "llm-providers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Connection id")),
    responses(
        (status = 200, description = "Where to authorize", body = OAuthAuthorizationResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "No such connection", body = ProblemDetails),
        (status = 422, description = "The kind has no interactive login", body = ProblemDetails),
        (status = 503, description = "No encryption key configured", body = ProblemDetails),
    )
)]
pub async fn relogin_llm_provider(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<OAuthAuthorizationResponse>, ApiError> {
    let origin = browser_origin(&state, &headers, connect_peer(peer))?;
    let target = LoginTarget::Relogin { id };
    Ok(Json(
        llm_connect::start(&state, &auth, target, &origin, AFTER_LOGIN.to_owned()).await?,
    ))
}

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
    if enrollment.supports_interactive_login() {
        return Err(ApiError::unprocessable(format!(
            "provider kind `{kind}` uses interactive login; \
             use POST /v1/llm-providers/{kind}/authorize"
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
