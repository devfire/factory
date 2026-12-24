use axum::Json;
use axum::extract::{Extension, State};
use factory_core::identity::AuthContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    DEFAULT_MEMBERSHIP_AUDIT_LIMIT, MAX_MEMBERSHIP_AUDIT_LIMIT, MeResponse,
    MembershipAuditListResponse, RevokeSessionsResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiPath, ApiQuery, validate_limit};

/// Returns the caller's user/tenant/role for the Bearer CLI session.
#[utoipa::path(
    get,
    path = "/v1/me",
    tag = "identity",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Authenticated caller identity", body = MeResponse),
    )
)]
pub async fn me(Extension(auth): Extension<AuthContext>) -> Json<MeResponse> {
    Json(MeResponse::from(&auth))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct MembershipAuditQuery {
    /// Maximum number of events to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}
pub(crate) fn own_tenant(auth: &AuthContext, tenant_id: Uuid) -> Result<(), ApiError> {
    // Cross-tenant answers 404 (no existence oracle, phase-2 rule).
    if tenant_id == auth.tenant_id {
        Ok(())
    } else {
        Err(ApiError::not_found("tenant not found"))
    }
}
/// Revoke every live session of a tenant member (tenant admin only).
#[utoipa::path(
    post, path = "/v1/tenants/{tenant_id}/memberships/{user_id}/revoke-sessions", tag = "identity",
    security(("bearer" = [])),
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant UUID (must be the caller's tenant)"),
        ("user_id" = Uuid, Path, description = "User UUID of the member to sign out"),
    ),
    responses(
        (status = 200, description = "Sessions revoked", body = RevokeSessionsResponse),
        (status = 403, description = "Tenant admin role required, or the target is the caller", body = ProblemDetails),
        (status = 404, description = "Not the caller's tenant", body = ProblemDetails),
    )
)]
pub async fn revoke_user_sessions(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((tenant_id, user_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<RevokeSessionsResponse>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let revoked = state
        .identity_store
        .revoke_user_sessions(&auth, user_id, state.clock.now())
        .await?;
    Ok(Json(RevokeSessionsResponse { revoked }))
}
/// List membership audit events of the caller's tenant, newest first (tenant admin only).
#[utoipa::path(
    get, path = "/v1/tenants/{tenant_id}/membership-audit", tag = "identity",
    security(("bearer" = [])),
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant UUID (must be the caller's tenant)"),
        MembershipAuditQuery
    ),
    responses(
        (status = 200, description = "Membership audit events", body = MembershipAuditListResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Not the caller's tenant", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_membership_audit(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(tenant_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<MembershipAuditQuery>,
) -> Result<Json<MembershipAuditListResponse>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let limit = validate_limit(
        query.limit,
        DEFAULT_MEMBERSHIP_AUDIT_LIMIT,
        MAX_MEMBERSHIP_AUDIT_LIMIT,
    )?;
    let events = state
        .identity_store
        .list_membership_audit(&auth, limit)
        .await?;
    Ok(Json(MembershipAuditListResponse {
        events: events.iter().map(Into::into).collect(),
    }))
}
