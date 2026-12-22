use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use factory_core::identity::AuthContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{MeResponse, MembershipAuditEventResponse, RevokeSessionsResponse};
use crate::error::ApiError;
use crate::handlers::validate_limit;

/// Returns the caller's user/tenant/role for the Bearer CLI session.
#[utoipa::path(
    get,
    path = "/v1/me",
    tag = "identity",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Authenticated caller identity", body = MeResponse),
        (status = 401, description = "Missing or invalid session token", body = crate::error::ProblemDetails),
    )
)]
pub async fn me(Extension(auth): Extension<AuthContext>) -> Json<MeResponse> {
    Json(MeResponse::from(&auth))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
pub struct MembershipAuditQuery {
    pub limit: Option<u32>,
}
fn own_tenant(auth: &AuthContext, tenant_id: Uuid) -> Result<(), ApiError> {
    // Cross-tenant answers 404 (no existence oracle, phase-2 rule).
    if tenant_id == auth.tenant_id {
        Ok(())
    } else {
        Err(ApiError::not_found("tenant not found"))
    }
}
/// Admin-only: revoke every live session of a tenant member (re-sync lever).
/// # Errors `404` cross-tenant; `403` non-admin/self; store-mapped otherwise.
#[utoipa::path(post, path = "/v1/tenants/{tenant_id}/memberships/{user_id}/revoke-sessions", tag = "identity", security(("bearer" = [])), params(("tenant_id" = Uuid, Path), ("user_id" = Uuid, Path)), responses((status = 200, description = "Sessions revoked", body = RevokeSessionsResponse), (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails), (status = 403, description = "Requires tenant admin", body = crate::error::ProblemDetails), (status = 404, description = "Tenant not found", body = crate::error::ProblemDetails)))]
pub async fn revoke_user_sessions(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((tenant_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RevokeSessionsResponse>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let revoked = state
        .identity_store
        .revoke_user_sessions(&auth, user_id, state.clock.now())
        .await?;
    Ok(Json(RevokeSessionsResponse { revoked }))
}
/// Admin-only: newest-first membership audit for the caller's tenant.
/// # Errors `404` cross-tenant; `403` non-admin; store-mapped otherwise.
#[utoipa::path(get, path = "/v1/tenants/{tenant_id}/membership-audit", tag = "identity", security(("bearer" = [])), params(("tenant_id" = Uuid, Path), MembershipAuditQuery), responses((status = 200, description = "Membership audit events", body = Vec<MembershipAuditEventResponse>), (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails), (status = 403, description = "Requires tenant admin", body = crate::error::ProblemDetails), (status = 404, description = "Tenant not found", body = crate::error::ProblemDetails), (status = 422, description = "Invalid query parameter", body = crate::error::ProblemDetails)))]
pub async fn list_membership_audit(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<MembershipAuditQuery>,
) -> Result<Json<Vec<MembershipAuditEventResponse>>, ApiError> {
    own_tenant(&auth, tenant_id)?;
    let limit = validate_limit(query.limit, 50, 200)?;
    let events = state
        .identity_store
        .list_membership_audit(&auth, limit)
        .await?;
    Ok(Json(events.iter().map(Into::into).collect()))
}
