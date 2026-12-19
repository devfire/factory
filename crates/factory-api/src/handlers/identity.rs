use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use factory_core::identity::{AuthContext, MembershipAuditEvent};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::ApiState;
use crate::error::{ApiError, RequestId};

/// `GET /v1/me` response: the authenticated user, active tenant, and role.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MeResponse {
    pub user_id: Uuid,
    pub login: String,
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub role: String,
}

impl From<&AuthContext> for MeResponse {
    fn from(auth: &AuthContext) -> Self {
        Self {
            user_id: auth.user_id,
            login: auth.login.clone(),
            tenant_id: auth.tenant_id,
            tenant_slug: auth.tenant_slug.clone(),
            role: auth.role.as_str().to_owned(),
        }
    }
}

/// Returns the caller's user/tenant/role for the Bearer CLI session.
#[utoipa::path(
    get,
    path = "/v1/me",
    tag = "identity",
    responses(
        (status = 200, description = "Authenticated caller identity", body = MeResponse),
        (status = 401, description = "Missing or invalid session token", body = crate::error::ProblemDetails),
    )
)]
pub async fn me(Extension(auth): Extension<AuthContext>) -> Json<MeResponse> {
    Json(MeResponse::from(&auth))
}

/// `POST .../revoke-sessions` response.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionsResponse { pub revoked: u64 }

/// One membership audit row on the wire.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MembershipAuditEventResponse {
    pub id: i64, pub tenant_id: Uuid, pub actor_user_id: Option<Uuid>, pub target_user_id: Uuid,
    pub event_type: String, pub role: Option<String>, pub created_at: chrono::DateTime<chrono::Utc>,
}
impl From<&MembershipAuditEvent> for MembershipAuditEventResponse {
    fn from(e: &MembershipAuditEvent) -> Self { Self { id: e.id, tenant_id: e.tenant_id, actor_user_id: e.actor_user_id, target_user_id: e.target_user_id, event_type: e.event_type.clone(), role: e.role.map(|r| r.as_str().to_owned()), created_at: e.created_at } }
}
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct MembershipAuditQuery { pub limit: Option<u32> }
fn own_tenant(auth: &AuthContext, tenant_id: Uuid, req_id: &str) -> Result<(), ApiError> {
    // Cross-tenant answers 404 (no existence oracle, phase-2 rule).
    if tenant_id == auth.tenant_id {
        Ok(())
    } else {
        Err(ApiError::not_found("tenant not found").with_request_id(Some(req_id.to_owned())))
    }
}
/// Admin-only: revoke every live session of a tenant member (re-sync lever).
/// # Errors `404` cross-tenant; `403` non-admin/self; store-mapped otherwise.
#[utoipa::path(post, path = "/v1/tenants/{tenant_id}/memberships/{user_id}/revoke-sessions", tag = "identity", params(("tenant_id" = Uuid, Path), ("user_id" = Uuid, Path)), responses((status = 200, description = "Sessions revoked", body = RevokeSessionsResponse), (status = 403, description = "Requires tenant admin", body = crate::error::ProblemDetails), (status = 404, description = "Tenant not found", body = crate::error::ProblemDetails)))]
pub async fn revoke_user_sessions(State(state): State<ApiState>, Extension(auth): Extension<AuthContext>, Extension(RequestId(req_id)): Extension<RequestId>, Path((tenant_id, user_id)): Path<(Uuid, Uuid)>) -> Result<Json<RevokeSessionsResponse>, ApiError> {
    own_tenant(&auth, tenant_id, &req_id)?;
    let revoked = state.identity_store.revoke_user_sessions(&auth, user_id, state.clock.now()).await.map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(RevokeSessionsResponse { revoked }))
}
/// Admin-only: newest-first membership audit for the caller's tenant.
/// # Errors `404` cross-tenant; `403` non-admin; store-mapped otherwise.
#[utoipa::path(get, path = "/v1/tenants/{tenant_id}/membership-audit", tag = "identity", params(("tenant_id" = Uuid, Path)), responses((status = 200, description = "Membership audit events", body = Vec<MembershipAuditEventResponse>), (status = 403, description = "Requires tenant admin", body = crate::error::ProblemDetails), (status = 404, description = "Tenant not found", body = crate::error::ProblemDetails)))]
pub async fn list_membership_audit(State(state): State<ApiState>, Extension(auth): Extension<AuthContext>, Extension(RequestId(req_id)): Extension<RequestId>, Path(tenant_id): Path<Uuid>, Query(query): Query<MembershipAuditQuery>) -> Result<Json<Vec<MembershipAuditEventResponse>>, ApiError> {
    own_tenant(&auth, tenant_id, &req_id)?;
    let events = state.identity_store.list_membership_audit(&auth, query.limit.unwrap_or(50)).await.map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(events.iter().map(Into::into).collect()))
}
