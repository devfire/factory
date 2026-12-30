//! Wire DTOs for membership administration and local accounts.

use std::fmt;

use chrono::{DateTime, Utc};
use factory_core::identity::ProviderKind;
use factory_core::identity_admin::{LocalUser, TenantMember};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::TenantRoleDto;

/// Where an account comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum IdentityProviderDto {
    Github,
    Gitlab,
    Local,
}

impl From<IdentityProviderDto> for ProviderKind {
    fn from(provider: IdentityProviderDto) -> Self {
        match provider {
            IdentityProviderDto::Github => Self::Github,
            IdentityProviderDto::Gitlab => Self::Gitlab,
            IdentityProviderDto::Local => Self::Local,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TenantMemberResponse {
    pub user_id: Uuid,
    /// `github`, `gitlab`, or `local`.
    pub provider: String,
    /// Numeric provider user id, or the local username.
    pub subject: String,
    /// Display name; empty until the user first logs in.
    pub login: String,
    pub role: TenantRoleDto,
    /// `provider` (follows login sync), `grant` (manual, outlives logins), or
    /// `override` (role pinned while the provider still reports membership).
    pub source: String,
    /// The local account is disabled.
    pub disabled: bool,
}

impl From<TenantMember> for TenantMemberResponse {
    fn from(m: TenantMember) -> Self {
        Self {
            user_id: m.user_id,
            provider: m.provider,
            subject: m.subject,
            login: m.login,
            role: m.role.into(),
            source: m.source,
            disabled: m.disabled,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TenantMemberListResponse {
    pub members: Vec<TenantMemberResponse>,
}

/// Grants an existing account a role in the tenant.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddTenantMemberRequest {
    pub provider: IdentityProviderDto,
    /// Numeric provider user id, or the local username.
    #[schema(max_length = 64)]
    pub subject: String,
    pub role: TenantRoleDto,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantMemberRequest {
    #[serde(deserialize_with = "super::non_null_value")]
    pub role: TenantRoleDto,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RemoveTenantMemberResponse {
    pub sessions_revoked: u64,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LocalUserResponse {
    pub user_id: Uuid,
    pub username: String,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<LocalUser> for LocalUserResponse {
    fn from(u: LocalUser) -> Self {
        Self {
            user_id: u.user_id,
            username: u.username,
            disabled: u.disabled,
            created_at: u.created_at,
            updated_at: u.updated_at,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LocalUserListResponse {
    pub users: Vec<LocalUserResponse>,
}

/// Request bodies carrying passwords: unknown fields are refused and `Debug`
/// prints no field.
macro_rules! secret_request {
    ($(#[$meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident),+ }) => {
        $(#[$meta])*
        #[derive(Serialize, Deserialize, ToSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: String,)+
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

secret_request!(CreateLocalUserRequest {
    #[schema(max_length = 64)]
    username,
    #[schema(min_length = 8, max_length = 128)]
    password
});
secret_request!(SetLocalPasswordRequest {
    #[schema(min_length = 8, max_length = 128)]
    password
});
secret_request!(ChangePasswordRequest {
    #[schema(max_length = 128)]
    current_password,
    #[schema(min_length = 8, max_length = 128)]
    new_password
});
secret_request!(LocalTokenRequest {
    #[schema(max_length = 64)]
    username,
    #[schema(max_length = 128)]
    password
});
