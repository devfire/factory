//! `/auth/device/*` (unauthenticated, RFC 8628 error bodies) and `/v1/auth/*`
//! (Bearer, problem details). Both are thin mappings onto [`AuthService`].
//!
//! [`AuthService`]: crate::auth_service::AuthService

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::identity::SessionKind;
use factory_core::ids::Sha256Hex;
use secrecy::ExposeSecret;

use crate::ApiState;
use crate::auth::{extract_bearer_token, hash_session_token};
use crate::auth_service::{AuthError, DeviceTokenPoll};
use crate::dto::{
    DeviceCodeResponse, DeviceErrorCode, DeviceErrorResponse, DeviceTokenRequest,
    DeviceTokenResponse, TenantListResponse, TenantMembershipDto, TenantSwitchRequest,
    TenantSwitchResponse, TokenType,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::ApiJson;

/// Browser approval page, served by `factory-web`.
const DEVICE_VERIFICATION_PATH: &str = "/auth/device";

/// Builds an RFC 8628 error response.
pub(crate) fn device_error(
    status: StatusCode,
    error: DeviceErrorCode,
    description: Option<&str>,
    interval: Option<i64>,
) -> Response {
    let body = DeviceErrorResponse {
        error,
        error_description: description.map(str::to_owned),
        interval,
    };
    (status, Json(body)).into_response()
}

fn server_error(err: &AuthError, operation: &'static str) -> Response {
    tracing::error!(error = %err, operation, "device flow failed");
    device_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        DeviceErrorCode::ServerError,
        None,
        None,
    )
}

/// Issue a device and user code pair (RFC 8628 §3.1). Rate limited to 5
/// requests per minute per client address.
#[utoipa::path(
    post, path = "/auth/device/code", tag = "auth",
    security(),
    responses(
        (status = 200, description = "Device and user codes", body = DeviceCodeResponse),
        (status = 403, description = "`invalid_request`: cross-origin browser request", body = DeviceErrorResponse),
        (status = 429, description = "`slow_down`: per-address request limit reached", body = DeviceErrorResponse,
            headers(("Retry-After" = i64, description = "Seconds to wait before retrying"))),
        (status = 500, description = "`server_error`", body = DeviceErrorResponse),
        (status = 503, description = "`temporarily_unavailable`: overloaded", body = DeviceErrorResponse),
        (status = 504, description = "`temporarily_unavailable`: timed out", body = DeviceErrorResponse),
    )
)]
pub async fn device_code(State(state): State<ApiState>) -> Response {
    match state.auth_service().create_device_code().await {
        Ok(code) => Json(DeviceCodeResponse {
            device_code: code.device_code.expose_secret().to_owned(),
            user_code: code.user_code,
            verification_uri: DEVICE_VERIFICATION_PATH.to_owned(),
            expires_in: code.expires_in,
            interval: code.interval,
        })
        .into_response(),
        Err(err) => server_error(&err, "create_device_code"),
    }
}

/// Poll for the session token of an approved device code (RFC 8628 §3.4).
/// Not limited per client address; each device code is throttled on its own
/// and answers `slow_down` when polled early.
#[utoipa::path(
    post, path = "/auth/device/token", tag = "auth",
    security(),
    request_body = DeviceTokenRequest,
    responses(
        (status = 200, description = "Session token, returned exactly once", body = DeviceTokenResponse),
        (status = 400, description = "`authorization_pending`, `slow_down`, `expired_token`, `invalid_grant`, `access_denied`, or `invalid_request`", body = DeviceErrorResponse),
        (status = 403, description = "`invalid_request`: cross-origin browser request", body = DeviceErrorResponse),
        (status = 410, description = "`consumed`: the token was already returned", body = DeviceErrorResponse),
        (status = 413, description = "`invalid_request`: body exceeds 256 KiB", body = DeviceErrorResponse),
        (status = 415, description = "`invalid_request`: body is not `application/json`", body = DeviceErrorResponse),
        (status = 500, description = "`server_error`", body = DeviceErrorResponse),
        (status = 503, description = "`temporarily_unavailable`: overloaded", body = DeviceErrorResponse),
        (status = 504, description = "`temporarily_unavailable`: timed out", body = DeviceErrorResponse),
    )
)]
pub async fn device_token(
    State(state): State<ApiState>,
    body: Result<Json<DeviceTokenRequest>, JsonRejection>,
) -> Response {
    let invalid = |status| device_error(status, DeviceErrorCode::InvalidRequest, None, None);
    let request = match body {
        Ok(Json(request)) if request.is_within_bounds() => request,
        Ok(_) => return invalid(StatusCode::BAD_REQUEST),
        Err(rejection) => {
            return invalid(match rejection.status() {
                status @ (StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNSUPPORTED_MEDIA_TYPE) => {
                    status
                }
                _ => StatusCode::BAD_REQUEST,
            });
        }
    };
    let pending = |error, interval| device_error(StatusCode::BAD_REQUEST, error, None, interval);
    match state
        .auth_service()
        .poll_device_code(&request.device_code)
        .await
    {
        Ok(DeviceTokenPoll::Authorized(session)) => Json(DeviceTokenResponse {
            access_token: session.token.expose_secret().to_owned(),
            token_type: TokenType::Bearer,
            expires_in: session.expires_in,
        })
        .into_response(),
        Ok(DeviceTokenPoll::Pending) => pending(DeviceErrorCode::AuthorizationPending, None),
        Ok(DeviceTokenPoll::SlowDown { interval_secs }) => {
            pending(DeviceErrorCode::SlowDown, Some(interval_secs))
        }
        Ok(DeviceTokenPoll::Expired) => pending(DeviceErrorCode::ExpiredToken, None),
        Ok(DeviceTokenPoll::Unknown) => pending(DeviceErrorCode::InvalidGrant, None),
        Ok(DeviceTokenPoll::Consumed) => {
            device_error(StatusCode::GONE, DeviceErrorCode::Consumed, None, None)
        }
        Ok(DeviceTokenPoll::Denied) => pending(DeviceErrorCode::AccessDenied, None),
        Err(err) => server_error(&err, "poll_device_code"),
    }
}

/// Hash of the Bearer token that `require_bearer_auth` already accepted.
fn bearer_hash(headers: &HeaderMap) -> Result<Sha256Hex, ApiError> {
    extract_bearer_token(headers)
        .map(|raw| hash_session_token(&raw))
        .ok_or_else(|| ApiError::from(AuthError::Unauthenticated))
}

/// Revoke the presented Bearer session.
#[utoipa::path(
    post, path = "/v1/auth/logout", tag = "auth",
    security(("bearer" = [])),
    responses(
        (status = 204, description = "Session revoked"),
    )
)]
pub async fn logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    state.auth_service().logout(&bearer_hash(&headers)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// List the tenants the Bearer session's user belongs to, for tenant pickers.
#[utoipa::path(
    get, path = "/v1/auth/tenants", tag = "auth",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Tenants the caller belongs to", body = TenantListResponse),
        (status = 401, description = "Invalid or expired session", body = ProblemDetails),
    )
)]
pub async fn list_tenants(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<TenantListResponse>, ApiError> {
    let tenants = state
        .auth_service()
        .list_tenants(&bearer_hash(&headers)?, SessionKind::Cli)
        .await?;
    Ok(Json(TenantListResponse {
        tenants: tenants.iter().map(TenantMembershipDto::from).collect(),
    }))
}

/// Move the Bearer session to another of the caller's tenants. The presented
/// token is revoked and a new one returned, expiring when the old one would have.
#[utoipa::path(
    post, path = "/v1/auth/tenant/switch", tag = "auth",
    security(("bearer" = [])),
    request_body = TenantSwitchRequest,
    responses(
        (status = 200, description = "Rotated session", body = TenantSwitchResponse),
        (status = 403, description = "Session or membership was revoked during the switch", body = ProblemDetails),
        (status = 404, description = "Not one of the caller's tenants", body = ProblemDetails),
        (status = 422, description = "Invalid request body", body = ProblemDetails),
    )
)]
pub async fn switch_tenant(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<TenantSwitchRequest>,
) -> Result<Response, ApiError> {
    if !request.is_within_bounds() {
        return Err(ApiError::unprocessable("slug must be 1 to 128 characters"));
    }
    let switched = state
        .auth_service()
        .switch_tenant(&bearer_hash(&headers)?, SessionKind::Cli, &request.slug)
        .await?;
    let mut response = Json(TenantSwitchResponse {
        tenant_slug: switched.tenant_slug,
        access_token: switched.session.token.expose_secret().to_owned(),
        token_type: TokenType::Bearer,
        expires_in: switched.session.expires_in,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
