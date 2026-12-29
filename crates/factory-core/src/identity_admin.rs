//! Runtime administration of tenant memberships and local accounts.
//!
//! Membership operations authorize the actor against the current membership
//! rows. Local-account operations do **not** authorize the actor: accounts are
//! deployment-wide, so only the caller (which knows the deployment's operator
//! account) can decide who may manage them. The actor is recorded for audit.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::IdentityStoreError;
use crate::identity::{AuthContext, NewSession, TenantRole};

/// One member of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantMember {
    pub user_id: Uuid,
    pub provider: String,
    pub subject: String,
    /// Display snapshot; empty until the user first logs in.
    pub login: String,
    pub role: TenantRole,
    /// `provider` (login sync), `grant`, or `override`.
    pub source: String,
    /// The member's local account is disabled.
    pub disabled: bool,
}

/// A local username/password account. Never carries the password hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUser {
    pub user_id: Uuid,
    pub username: String,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// What removing a membership did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedMembership {
    /// Live sessions of the user in the tenant that were revoked.
    pub sessions_revoked: u64,
}

/// Why a password is being replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordChange<'a> {
    /// Set by the operator.
    Reset,
    /// Set by the account's owner, who proved knowledge of the password
    /// behind `current_hash`; fails if it changed in the meantime.
    Own { current_hash: &'a str },
}

#[async_trait]
pub trait IdentityAdminStore: Send + Sync + 'static {
    /// Members of the actor's tenant (tenant admin only).
    async fn list_members(
        &self,
        actor: &AuthContext,
    ) -> Result<Vec<TenantMember>, IdentityStoreError>;

    /// Grants an existing account `role` in the actor's tenant. Clears an
    /// earlier removal. `allow_personal` permits adding to a personal tenant.
    async fn add_member(
        &self,
        actor: &AuthContext,
        provider: &str,
        subject: &str,
        role: TenantRole,
        allow_personal: bool,
        now: DateTime<Utc>,
    ) -> Result<TenantMember, IdentityStoreError>;

    /// Changes a member's role. Refuses to leave the tenant without an admin.
    async fn set_member_role(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<TenantMember, IdentityStoreError>;

    /// Removes a member, revokes their sessions in the tenant and stops login
    /// sync from adding them back. Refuses to remove the last admin.
    async fn remove_member(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<RemovedMembership, IdentityStoreError>;

    /// The user behind a local account, disabled or not.
    async fn local_user_id(&self, username: &str) -> Result<Option<Uuid>, IdentityStoreError>;

    /// `(username, password hash)` of an enabled local account of `user_id`.
    async fn local_credential_of(
        &self,
        user_id: Uuid,
    ) -> Result<Option<(String, String)>, IdentityStoreError>;

    async fn list_local_users(&self) -> Result<Vec<LocalUser>, IdentityStoreError>;

    /// Creates a new account; an existing username is a conflict, never an
    /// overwrite.
    async fn create_local_user(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, IdentityStoreError>;

    /// Replaces the password and revokes every session and unredeemed device
    /// approval of the account.
    async fn set_local_password(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        change: PasswordChange<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError>;

    /// Disables (revoking all access) or re-enables an account. Disabling the
    /// only enabled admin of a shared tenant is refused.
    async fn set_local_user_disabled(
        &self,
        actor: &AuthContext,
        username: &str,
        disabled: bool,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, IdentityStoreError>;

    /// Persists `session` only while `username` is enabled and still has
    /// `verified_hash`, so a concurrent reset or disable cannot be outrun.
    async fn create_local_session(
        &self,
        username: &str,
        verified_hash: &str,
        session: &NewSession,
    ) -> Result<bool, IdentityStoreError>;
}

/// What [`check_membership_change`] decides on. "Other" excludes the target
/// and disabled accounts.
#[derive(Debug, Clone, Copy)]
pub struct MembershipChange<'a> {
    pub actor_role: TenantRole,
    pub tenant_kind: &'a str,
    /// The target's role now; `None` when being added.
    pub current: Option<TenantRole>,
    /// The role requested; `None` when being removed.
    pub new: Option<TenantRole>,
    /// The tenant is the target's own personal tenant.
    pub own_personal_tenant: bool,
    pub other_admin: bool,
    pub other_owner: bool,
}

/// Role rules shared by every [`IdentityAdminStore`].
///
/// # Errors
///
/// [`IdentityStoreError::Forbidden`] when the actor may not make the change,
/// [`IdentityStoreError::IdentityConflict`] when the tenant may not be left that way.
pub fn check_membership_change(change: &MembershipChange<'_>) -> Result<(), IdentityStoreError> {
    let forbidden = |reason: &str| {
        Err(IdentityStoreError::Forbidden {
            reason: reason.to_owned(),
        })
    };
    let conflict = |reason: &str| {
        Err(IdentityStoreError::IdentityConflict {
            reason: reason.to_owned(),
        })
    };
    if !change.actor_role.is_admin() {
        return forbidden("managing memberships requires tenant admin role");
    }
    let owner = Some(TenantRole::Owner);
    if (change.current == owner || change.new == owner) && change.actor_role != TenantRole::Owner {
        return forbidden("only an owner can grant, change or remove the owner role");
    }
    if change.new == owner && change.tenant_kind == "group" {
        return conflict("organisation tenants have no owner role");
    }
    if change.own_personal_tenant {
        return conflict("a user's membership of their personal tenant cannot be changed");
    }
    if change.current == owner && change.new != owner && !change.other_owner {
        return conflict("the tenant must keep at least one owner");
    }
    let is_admin = |role: Option<TenantRole>| role.is_some_and(|r| r.is_admin());
    if is_admin(change.current) && !is_admin(change.new) && !change.other_admin {
        return conflict("the tenant must keep at least one admin");
    }
    Ok(())
}
