//! Wire DTOs for identity and tenant membership audit endpoints.

use chrono::{DateTime, Utc};
use factory_core::identity::{AuthContext, MembershipAuditEvent};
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

/// `POST .../revoke-sessions` response.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionsResponse {
    pub revoked: u64,
}

/// One membership audit row on the wire.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MembershipAuditEventResponse {
    pub id: i64,
    pub tenant_id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub target_user_id: Uuid,
    pub event_type: String,
    pub role: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<&MembershipAuditEvent> for MembershipAuditEventResponse {
    fn from(e: &MembershipAuditEvent) -> Self {
        Self {
            id: e.id,
            tenant_id: e.tenant_id,
            actor_user_id: e.actor_user_id,
            target_user_id: e.target_user_id,
            event_type: e.event_type.clone(),
            role: e.role.map(|r| r.as_str().to_owned()),
            created_at: e.created_at,
        }
    }
}
