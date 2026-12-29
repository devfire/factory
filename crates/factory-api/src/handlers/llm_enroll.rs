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
use factory_core::llm_provider::LlmProviderKind;
use url::Url;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{EnrollLlmProviderRequest, LlmProviderResponse, OAuthAuthorizationResponse};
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
    let kind = LlmProviderKind::parse(&kind)
        .map_err(|_| ApiError::not_found(format!("unknown LLM provider kind `{kind}`")))?;
    let conn = state
        .llm_providers()
        .enroll(&auth, &kind, body.display_name, body.config)
        .await?;
    Ok(Json(LlmProviderResponse::from(&conn)))
}
