//! Wire types of `/auth/device/*` (RFC 8628) and `/v1/auth/*`.

use std::fmt;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::TenantRoleDto;

/// Upper bound on the opaque `device_code` and on a tenant reference.
const MAX_AUTH_FIELD_CHARS: usize = 128;

/// Device/user code pair (RFC 8628 §3.2).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceCodeResponse {
    /// Secret the device polls with.
    pub device_code: String,
    /// Code the user types on the verification page.
    pub user_code: String,
    /// Path of the browser approval page, relative to the public origin.
    pub verification_uri: String,
    /// Seconds until both codes expire.
    pub expires_in: i64,
    /// Minimum seconds between polls.
    pub interval: i64,
}

impl fmt::Debug for DeviceCodeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCodeResponse")
            .field("device_code", &"[REDACTED]")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// Body of one device-token poll. Unknown members are ignored (RFC 6749 §3.2).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceTokenRequest {
    #[schema(max_length = 128)]
    pub device_code: String,
}

impl DeviceTokenRequest {
    /// Whether `device_code` is within the documented bound.
    #[must_use]
    pub fn is_within_bounds(&self) -> bool {
        self.device_code.chars().count() <= MAX_AUTH_FIELD_CHARS
    }
}

impl fmt::Debug for DeviceTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokenRequest")
            .field("device_code", &"[REDACTED]")
            .finish()
    }
}

/// Token type of every issued session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum TokenType {
    Bearer,
}

/// Successful device-token response (RFC 6749 §5.1).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceTokenResponse {
    pub access_token: String,
    pub token_type: TokenType,
    /// Seconds until the session expires.
    pub expires_in: u32,
}

impl fmt::Debug for DeviceTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// `error` values of the device-flow endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceErrorCode {
    /// The user has not approved the code yet; keep polling.
    AuthorizationPending,
    /// Polling or requesting too fast; back off.
    SlowDown,
    ExpiredToken,
    /// The token for this code was already handed out.
    Consumed,
    /// Unknown device code.
    InvalidGrant,
    /// The approver lost access; a permanent refusal, not a temporary one.
    AccessDenied,
    /// Malformed, oversize, or cross-origin request.
    InvalidRequest,
    ServerError,
    /// Overloaded or timed out; retry later.
    TemporarilyUnavailable,
}

impl DeviceErrorCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::ExpiredToken => "expired_token",
            Self::Consumed => "consumed",
            Self::InvalidGrant => "invalid_grant",
            Self::AccessDenied => "access_denied",
            Self::InvalidRequest => "invalid_request",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

/// RFC 8628 / RFC 6749 error body used by `/auth/device/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeviceErrorResponse {
    pub error: DeviceErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    /// New minimum polling interval, sent with `slow_down` on the token endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<i64>,
}

/// Body of `POST /v1/auth/tenant/switch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TenantSwitchRequest {
    /// Slug or UUID of one of the caller's tenants.
    #[schema(min_length = 1, max_length = 128)]
    pub slug: String,
}

impl TenantSwitchRequest {
    /// Whether `slug` is within the documented bounds.
    #[must_use]
    pub fn is_within_bounds(&self) -> bool {
        !self.slug.is_empty() && self.slug.chars().count() <= MAX_AUTH_FIELD_CHARS
    }
}

/// One tenant the caller belongs to, for tenant pickers.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TenantMembershipDto {
    pub tenant_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub kind: String,
    pub role: TenantRoleDto,
}

impl From<&factory_core::identity::TenantMembershipInfo> for TenantMembershipDto {
    fn from(t: &factory_core::identity::TenantMembershipInfo) -> Self {
        Self {
            tenant_id: t.tenant_id,
            slug: t.slug.clone(),
            display_name: t.display_name.clone(),
            kind: t.kind.clone(),
            role: t.role.into(),
        }
    }
}

/// Response of `GET /v1/auth/tenants`: every tenant the caller belongs to.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TenantListResponse {
    pub tenants: Vec<TenantMembershipDto>,
}

/// The rotated session. The previous token is revoked.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct TenantSwitchResponse {
    pub tenant_slug: String,
    pub access_token: String,
    pub token_type: TokenType,
    /// Seconds until expiry, inherited from the previous session.
    pub expires_in: u32,
}

impl fmt::Debug for TenantSwitchResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantSwitchResponse")
            .field("tenant_slug", &self.tenant_slug)
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}
