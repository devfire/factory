//! `/v1` membership and local-account administration, plus the headless local
//! login. Thin mappings onto [`IdentityAdminService`] and [`AuthService`].
//!
//! [`IdentityAdminService`]: crate::services::identity_admin::IdentityAdminService
//! [`AuthService`]: crate::auth_service::AuthService

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::identity::{AuthContext, SessionKind};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    AddTenantMemberRequest, ChangePasswordRequest, CreateLocalUserRequest, DeviceTokenResponse,
    LocalTokenRequest, LocalUserListResponse, LocalUserResponse, RemoveTenantMemberResponse,
    SetLocalPasswordRequest, TenantMemberListResponse, TenantMemberResponse, TokenType,
    UpdateTenantMemberRequest,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::identity::own_tenant;
use crate::handlers::{ApiJson, ApiPath};

/// Members of the caller's tenant (tenant admin only).
#[utoipa::path(
    get, path = "/v1/tenants/{tenant_id}/memberships", tag = "identity",
    security(("bearer" = [])),
    params(("tenant_id" = Uuid, Path, description = "Tenant UUID (must be the caller's tenant)")),
    responses(
        (status = 200, description = "Members", body = TenantMemberListResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Not the caller's tenant", body = ProblemDetails),
    )
)]
pub async fn list_members(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(tenant_id): ApiPath<Uuid>,
) -> Result<Json<TenantMemberListResponse>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let members = state.identity_admin().members(&auth).await?;
    Ok(Json(TenantMemberListResponse {
        members: members.into_iter().map(Into::into).collect(),
    }))
}

/// Grant an existing account a role in the caller's tenant (tenant admin only).
/// The grant outlives later provider logins. Only the local operator account
/// can add members to a personal tenant.
#[utoipa::path(
    post, path = "/v1/tenants/{tenant_id}/memberships", tag = "identity",
    security(("bearer" = [])),
    params(("tenant_id" = Uuid, Path, description = "Tenant UUID (must be the caller's tenant)")),
    request_body = AddTenantMemberRequest,
    responses(
        (status = 201, description = "Member added", body = TenantMemberResponse),
        (status = 403, description = "Tenant admin role required, the owner role without being an owner, or a personal tenant", body = ProblemDetails),
        (status = 404, description = "Not the caller's tenant, or no such account", body = ProblemDetails),
        (status = 409, description = "Already a member, or the role is not allowed in this tenant", body = ProblemDetails),
        (status = 422, description = "Invalid request body", body = ProblemDetails),
    )
)]
pub async fn add_member(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(tenant_id): ApiPath<Uuid>,
    ApiJson(request): ApiJson<AddTenantMemberRequest>,
) -> Result<(StatusCode, Json<TenantMemberResponse>), ApiError> {
    own_tenant(&auth, tenant_id)?;
    let member = state
        .identity_admin()
        .add_member(
            &auth,
            request.provider.into(),
            &request.subject,
            request.role.into(),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(member.into())))
}

/// Change a member's role (tenant admin only). In an organisation tenant the
/// role stays across logins, and the membership still ends once the provider
/// stops reporting it, unless it was granted manually.
#[utoipa::path(
    patch, path = "/v1/tenants/{tenant_id}/memberships/{user_id}", tag = "identity",
    security(("bearer" = [])),
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant UUID (must be the caller's tenant)"),
        ("user_id" = Uuid, Path, description = "User UUID of the member"),
    ),
    request_body = UpdateTenantMemberRequest,
    responses(
        (status = 200, description = "Updated member", body = TenantMemberResponse),
        (status = 403, description = "Tenant admin role required, or the owner role without being an owner", body = ProblemDetails),
        (status = 404, description = "Not the caller's tenant, or not a member", body = ProblemDetails),
        (status = 409, description = "Would leave no admin or owner, or the membership is fixed", body = ProblemDetails),
        (status = 422, description = "Invalid request body", body = ProblemDetails),
    )
)]
pub async fn update_member(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((tenant_id, user_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<UpdateTenantMemberRequest>,
) -> Result<Json<TenantMemberResponse>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let member = state
        .identity_admin()
        .set_member_role(&auth, user_id, request.role.into())
        .await?;
    Ok(Json(member.into()))
}

/// Remove a member (tenant admin only). Their sessions in the tenant end, and
/// later provider logins do not add them back until they are granted again.
#[utoipa::path(
    delete, path = "/v1/tenants/{tenant_id}/memberships/{user_id}", tag = "identity",
    security(("bearer" = [])),
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant UUID (must be the caller's tenant)"),
        ("user_id" = Uuid, Path, description = "User UUID of the member"),
    ),
    responses(
        (status = 200, description = "Member removed", body = RemoveTenantMemberResponse),
        (status = 403, description = "Tenant admin role required, or removing an owner without being one", body = ProblemDetails),
        (status = 404, description = "Not the caller's tenant, or not a member", body = ProblemDetails),
        (status = 409, description = "Would leave no admin or owner, or the membership is fixed", body = ProblemDetails),
    )
)]
pub async fn remove_member(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((tenant_id, user_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<RemoveTenantMemberResponse>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let removed = state.identity_admin().remove_member(&auth, user_id).await?;
    Ok(Json(RemoveTenantMemberResponse {
        sessions_revoked: removed.sessions_revoked,
    }))
}

/// All local accounts (local operator account only).
#[utoipa::path(
    get, path = "/v1/local-users", tag = "identity",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Local accounts", body = LocalUserListResponse),
        (status = 403, description = "Not the local operator account", body = ProblemDetails),
        (status = 404, description = "Local login is not enabled", body = ProblemDetails),
    )
)]
pub async fn list_local_users(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<LocalUserListResponse>, ApiError> {
    let users = state.identity_admin().local_users(&auth).await?;
    Ok(Json(LocalUserListResponse {
        users: users.into_iter().map(Into::into).collect(),
    }))
}

/// Create a local account with its own personal tenant (local operator account
/// only). Add it to other tenants through their memberships.
#[utoipa::path(
    post, path = "/v1/local-users", tag = "identity",
    security(("bearer" = [])),
    request_body = CreateLocalUserRequest,
    responses(
        (status = 201, description = "Account created", body = LocalUserResponse),
        (status = 403, description = "Not the local operator account", body = ProblemDetails),
        (status = 404, description = "Local login is not enabled", body = ProblemDetails),
        (status = 409, description = "The username is taken", body = ProblemDetails),
        (status = 422, description = "Invalid username or password", body = ProblemDetails),
    )
)]
pub async fn create_local_user(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(request): ApiJson<CreateLocalUserRequest>,
) -> Result<(StatusCode, Json<LocalUserResponse>), ApiError> {
    let user = state
        .identity_admin()
        .create_local_user(
            &auth,
            &request.username,
            SecretString::from(request.password),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(user.into())))
}

/// Reset another account's password, ending all of its sessions (local
/// operator account only).
#[utoipa::path(
    put, path = "/v1/local-users/{username}/password", tag = "identity",
    security(("bearer" = [])),
    params(("username" = String, Path, description = "Local username")),
    request_body = SetLocalPasswordRequest,
    responses(
        (status = 204, description = "Password replaced"),
        (status = 403, description = "Not the local operator account, or its own account", body = ProblemDetails),
        (status = 404, description = "No such account, or local login is not enabled", body = ProblemDetails),
        (status = 422, description = "Invalid username or password", body = ProblemDetails),
    )
)]
pub async fn reset_local_password(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(username): ApiPath<String>,
    ApiJson(request): ApiJson<SetLocalPasswordRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .identity_admin()
        .reset_password(&auth, &username, SecretString::from(request.password))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Disable an account, ending all of its sessions (local operator account
/// only). Memberships are kept.
#[utoipa::path(
    post, path = "/v1/local-users/{username}/disable", tag = "identity",
    security(("bearer" = [])),
    params(("username" = String, Path, description = "Local username")),
    responses(
        (status = 200, description = "Disabled account", body = LocalUserResponse),
        (status = 403, description = "Not the local operator account, or its own account", body = ProblemDetails),
        (status = 404, description = "No such account, or local login is not enabled", body = ProblemDetails),
        (status = 409, description = "The account is the last admin or owner of a tenant", body = ProblemDetails),
        (status = 422, description = "Invalid username", body = ProblemDetails),
    )
)]
pub async fn disable_local_user(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(username): ApiPath<String>,
) -> Result<Json<LocalUserResponse>, ApiError> {
    let user = state
        .identity_admin()
        .set_disabled(&auth, &username, true)
        .await?;
    Ok(Json(user.into()))
}

/// Re-enable a disabled account with its previous password (local operator
/// account only).
#[utoipa::path(
    post, path = "/v1/local-users/{username}/enable", tag = "identity",
    security(("bearer" = [])),
    params(("username" = String, Path, description = "Local username")),
    responses(
        (status = 200, description = "Enabled account", body = LocalUserResponse),
        (status = 403, description = "Not the local operator account, or its own account", body = ProblemDetails),
        (status = 404, description = "No such account, or local login is not enabled", body = ProblemDetails),
        (status = 422, description = "Invalid username", body = ProblemDetails),
    )
)]
pub async fn enable_local_user(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(username): ApiPath<String>,
) -> Result<Json<LocalUserResponse>, ApiError> {
    let user = state
        .identity_admin()
        .set_disabled(&auth, &username, false)
        .await?;
    Ok(Json(user.into()))
}

/// Change the caller's local password. Every session of the account ends,
/// including this one. Shares the login rate limit.
#[utoipa::path(
    put, path = "/v1/me/password", tag = "identity",
    security(("bearer" = [])),
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Password changed; log in again"),
        (status = 403, description = "Wrong current password, or not a local account", body = ProblemDetails),
        (status = 404, description = "Local login is not enabled", body = ProblemDetails),
        (status = 409, description = "The account changed concurrently", body = ProblemDetails),
        (status = 422, description = "Invalid new password", body = ProblemDetails),
        (status = 429, description = "Attempt limit reached", body = ProblemDetails,
            headers(("Retry-After" = i64, description = "Seconds to wait before retrying"))),
    )
)]
pub async fn change_password(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(request): ApiJson<ChangePasswordRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .identity_admin()
        .change_own_password(
            &auth,
            SecretString::from(request.current_password),
            SecretString::from(request.new_password),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Exchange a local username and password for a CLI session token, for
/// headless clients. Exists only when local login is enabled. Unknown users,
/// disabled accounts and wrong passwords answer identically. Shares the login
/// rate limit with the browser sign-in form.
#[utoipa::path(
    post, path = "/auth/local/token", tag = "auth",
    security(),
    request_body = LocalTokenRequest,
    responses(
        (status = 200, description = "Session token in the caller's personal tenant", body = DeviceTokenResponse),
        (status = 400, description = "Malformed JSON", body = ProblemDetails),
        (status = 401, description = "Invalid username or password", body = ProblemDetails),
        (status = 403, description = "Cross-origin browser request", body = ProblemDetails),
        (status = 404, description = "Local login is not enabled", body = ProblemDetails),
        (status = 413, description = "Request body exceeds 256 KiB", body = ProblemDetails),
        (status = 415, description = "Body is not `application/json`", body = ProblemDetails),
        (status = 422, description = "Invalid request body", body = ProblemDetails),
        (status = 429, description = "Attempt limit reached", body = ProblemDetails,
            headers(("Retry-After" = i64, description = "Seconds to wait before retrying"))),
        (status = 500, description = "Unexpected failure", body = ProblemDetails),
        (status = 503, description = "Overloaded", body = ProblemDetails),
        (status = 504, description = "Timed out", body = ProblemDetails),
    )
)]
pub async fn local_token(
    State(state): State<ApiState>,
    ApiJson(request): ApiJson<LocalTokenRequest>,
) -> Result<Response, ApiError> {
    if !state.config.local_login_enabled {
        return Err(ApiError::not_found("local login is not enabled"));
    }
    let session = state
        .auth_service()
        .local_login(
            &request.username,
            SecretString::from(request.password),
            SessionKind::Cli,
        )
        .await?;
    let mut response = Json(DeviceTokenResponse {
        access_token: session.token.expose_secret().to_owned(),
        token_type: TokenType::Bearer,
        expires_in: session.expires_in,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
