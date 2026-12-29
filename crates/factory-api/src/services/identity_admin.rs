//! Tenant membership and local-account administration.
//!
//! Who may do what:
//! - Memberships: admins of the caller's own tenant.
//! - Local accounts are deployment-wide identities, and every user is an admin
//!   of their own personal tenant, so no tenant role grants them. Only the
//!   deployment's operator account (`--local-username`) manages them.
//! - A password: its owner, who proves the current one.

use std::sync::Arc;

use factory_core::identity::{
    AuthContext, IdentityStore, MembershipAuditCursor, MembershipAuditEvent, ProviderKind,
    TenantRole,
};
use factory_core::identity_admin::{LocalUser, PasswordChange, RemovedMembership, TenantMember};
use factory_core::local_auth::{hash_password, normalize_username, validate_password};
use factory_core::ports::Clock;
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::auth_service::verify_password_blocking;
use crate::error::ApiError;

pub struct IdentityAdminService {
    store: Arc<dyn IdentityStore>,
    clock: Arc<dyn Clock>,
    local_login_enabled: bool,
    operator: Option<String>,
}

fn username_of(raw: &str) -> Result<String, ApiError> {
    normalize_username(raw).ok_or_else(|| {
        ApiError::unprocessable(
            "username must be 1-64 characters of [a-z0-9._-], starting alphanumeric",
        )
    })
}

async fn hash(password: SecretString) -> Result<String, ApiError> {
    validate_password(password.expose_secret())
        .map_err(|err| ApiError::unprocessable(err.to_string()))?;
    tokio::task::spawn_blocking(move || hash_password(password.expose_secret()))
        .await
        .map_err(|_| ApiError::internal("password hashing task failed"))?
        .map_err(|err| ApiError::internal(err.to_string()))
}

impl IdentityAdminService {
    #[must_use]
    pub fn new(
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
        local_login_enabled: bool,
        operator: Option<String>,
    ) -> Self {
        Self {
            store,
            clock,
            local_login_enabled,
            operator,
        }
    }

    fn require_local_login(&self) -> Result<(), ApiError> {
        if self.local_login_enabled {
            Ok(())
        } else {
            Err(ApiError::not_found("local login is not enabled"))
        }
    }

    async fn is_operator(&self, auth: &AuthContext) -> Result<bool, ApiError> {
        let Some(operator) = self
            .operator
            .as_deref()
            .filter(|_| self.local_login_enabled)
        else {
            return Ok(false);
        };
        Ok(self.store.local_user_id(operator).await? == Some(auth.user_id))
    }

    async fn require_operator(&self, auth: &AuthContext) -> Result<(), ApiError> {
        self.require_local_login()?;
        if self.is_operator(auth).await? {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "only the deployment's local operator account can manage local accounts",
            ))
        }
    }

    /// The operator's own account changes only with its current password.
    async fn other_account(&self, auth: &AuthContext, raw: &str) -> Result<String, ApiError> {
        self.require_operator(auth).await?;
        let username = username_of(raw)?;
        if self.store.local_user_id(&username).await? == Some(auth.user_id) {
            return Err(ApiError::forbidden(
                "cannot reset or disable your own account (change your password instead)",
            ));
        }
        Ok(username)
    }

    pub async fn members(&self, auth: &AuthContext) -> Result<Vec<TenantMember>, ApiError> {
        auth.require_admin("listing memberships")?;
        Ok(self.store.list_members(auth).await?)
    }

    pub async fn add_member(
        &self,
        auth: &AuthContext,
        provider: ProviderKind,
        subject: &str,
        role: TenantRole,
    ) -> Result<TenantMember, ApiError> {
        auth.require_admin("adding a member")?;
        let subject = if provider == ProviderKind::Local {
            username_of(subject)?
        } else if !subject.is_empty()
            && subject.len() <= 64
            && subject.bytes().all(|b| b.is_ascii_digit())
        {
            subject.to_owned()
        } else {
            return Err(ApiError::unprocessable(
                "subject must be the provider's numeric user id",
            ));
        };
        // Personal tenants are closed: anyone has one, and adding to it would
        // let them probe for accounts and pull others into their workspace.
        let allow_personal = self.is_operator(auth).await?;
        Ok(self
            .store
            .add_member(
                auth,
                provider.as_str(),
                &subject,
                role,
                allow_personal,
                self.clock.now(),
            )
            .await?)
    }

    pub async fn set_member_role(
        &self,
        auth: &AuthContext,
        user_id: Uuid,
        role: TenantRole,
    ) -> Result<TenantMember, ApiError> {
        auth.require_admin("changing a member's role")?;
        Ok(self
            .store
            .set_member_role(auth, user_id, role, self.clock.now())
            .await?)
    }

    pub async fn remove_member(
        &self,
        auth: &AuthContext,
        user_id: Uuid,
    ) -> Result<RemovedMembership, ApiError> {
        auth.require_admin("removing a member")?;
        Ok(self
            .store
            .remove_member(auth, user_id, self.clock.now())
            .await?)
    }

    pub async fn local_users(&self, auth: &AuthContext) -> Result<Vec<LocalUser>, ApiError> {
        self.require_operator(auth).await?;
        Ok(self.store.list_local_users().await?)
    }

    pub async fn create_local_user(
        &self,
        auth: &AuthContext,
        username: &str,
        password: SecretString,
    ) -> Result<LocalUser, ApiError> {
        self.require_operator(auth).await?;
        let username = username_of(username)?;
        let hash = hash(password).await?;
        Ok(self
            .store
            .create_local_user(auth, &username, &hash, self.clock.now())
            .await?)
    }

    pub async fn reset_password(
        &self,
        auth: &AuthContext,
        username: &str,
        password: SecretString,
    ) -> Result<(), ApiError> {
        let username = self.other_account(auth, username).await?;
        let hash = hash(password).await?;
        Ok(self
            .store
            .set_local_password(
                auth,
                &username,
                &hash,
                PasswordChange::Reset,
                self.clock.now(),
            )
            .await?)
    }

    pub async fn set_disabled(
        &self,
        auth: &AuthContext,
        username: &str,
        disabled: bool,
    ) -> Result<LocalUser, ApiError> {
        let username = self.other_account(auth, username).await?;
        Ok(self
            .store
            .set_local_user_disabled(auth, &username, disabled, self.clock.now())
            .await?)
    }

    /// Replaces the caller's password, ending every session of the account
    /// including the one making the request.
    pub async fn change_own_password(
        &self,
        auth: &AuthContext,
        current: SecretString,
        new: SecretString,
    ) -> Result<(), ApiError> {
        self.require_local_login()?;
        let Some((username, current_hash)) = self.store.local_credential_of(auth.user_id).await?
        else {
            return Err(ApiError::forbidden("not a local account"));
        };
        // 403, not 401: the session itself is fine.
        if !verify_password_blocking(Some(current_hash.clone()), current).await {
            return Err(ApiError::forbidden("current password is incorrect"));
        }
        let hash = hash(new).await?;
        Ok(self
            .store
            .set_local_password(
                auth,
                &username,
                &hash,
                PasswordChange::Own {
                    current_hash: &current_hash,
                },
                self.clock.now(),
            )
            .await?)
    }

    fn own_tenant(auth: &AuthContext, tenant_id: Uuid) -> Result<(), ApiError> {
        // Cross-tenant answers 404 (no existence oracle).
        if tenant_id == auth.tenant_id {
            Ok(())
        } else {
            Err(ApiError::not_found("tenant not found"))
        }
    }

    /// Revoke every live session of a tenant member (tenant admin only).
    pub async fn revoke_sessions(
        &self,
        auth: &AuthContext,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<u64, ApiError> {
        Self::own_tenant(auth, tenant_id)?;
        Ok(self
            .store
            .revoke_user_sessions(auth, user_id, self.clock.now())
            .await?)
    }

    /// List membership audit events of the caller's tenant, newest first.
    pub async fn membership_audit(
        &self,
        auth: &AuthContext,
        tenant_id: Uuid,
        limit: u32,
        after: Option<MembershipAuditCursor>,
    ) -> Result<Vec<MembershipAuditEvent>, ApiError> {
        Self::own_tenant(auth, tenant_id)?;
        Ok(self.store.list_membership_audit(auth, limit, after).await?)
    }
}
