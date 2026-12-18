use axum::Json;
use axum::extract::Extension;
use factory_core::identity::AuthContext;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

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
