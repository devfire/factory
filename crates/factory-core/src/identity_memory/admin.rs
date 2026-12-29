//! [`IdentityAdminStore`] for the in-memory store.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    InMemoryIdentityStore, Inner, LocalCredential, SessionRec, backend, push_audit,
    upsert_personal_tenant,
};
use crate::error::{IdentityStoreError, SharedStoreError};
use crate::identity::{AuthContext, ExternalIdentity, NewSession, TenantRole};
use crate::identity_admin::{
    IdentityAdminStore, LocalUser, MembershipChange, PasswordChange, RemovedMembership,
    TenantMember, check_membership_change,
};

impl Inner {
    fn member(&self, tenant_id: Uuid, user_id: Uuid) -> Result<TenantMember, IdentityStoreError> {
        let missing = IdentityStoreError::IdentityNotFound("tenant member");
        let Some(role) = self.memberships.get(&(tenant_id, user_id)).copied() else {
            return Err(missing);
        };
        let Some((provider, subject)) = self
            .identities
            .iter()
            .filter(|(_, u)| **u == user_id)
            .map(|(key, _)| key.clone())
            .min()
        else {
            return Err(missing);
        };
        let key = (tenant_id, user_id);
        let source = if self.granted.contains(&key) {
            "grant"
        } else if self.overridden.contains(&key) {
            "override"
        } else {
            "provider"
        };
        Ok(TenantMember {
            user_id,
            provider,
            subject,
            login: self.logins.get(&user_id).cloned().unwrap_or_default(),
            role,
            source: source.to_owned(),
            disabled: self.is_disabled(user_id),
        })
    }

    fn role_in(&self, tenant_id: Uuid, user_id: Uuid) -> TenantRole {
        self.memberships
            .get(&(tenant_id, user_id))
            .copied()
            .unwrap_or(TenantRole::Member)
    }

    fn is_own_personal_tenant(&self, tenant_id: Uuid, user_id: Uuid) -> bool {
        self.tenants.get(&tenant_id).is_some_and(|t| {
            t.kind == "personal"
                && self.identities.iter().any(|((provider, subject), u)| {
                    *u == user_id && t.slug == format!("{provider}-user-{subject}")
                })
        })
    }

    fn has_other(&self, tenant_id: Uuid, user_id: Uuid, owner_only: bool) -> bool {
        self.memberships.iter().any(|((t, u), role)| {
            *t == tenant_id
                && *u != user_id
                && (*role == TenantRole::Owner || (!owner_only && role.is_admin()))
                && self.can_sign_in(*u)
        })
    }

    fn check_change(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        current: Option<TenantRole>,
        new: Option<TenantRole>,
    ) -> Result<(), IdentityStoreError> {
        let tenant_id = actor.tenant_id;
        check_membership_change(&MembershipChange {
            actor_role: self.role_in(tenant_id, actor.user_id),
            tenant_kind: self.tenants.get(&tenant_id).map_or("", |t| t.kind.as_str()),
            current,
            new,
            own_personal_tenant: self.is_own_personal_tenant(tenant_id, user_id),
            other_admin: self.has_other(tenant_id, user_id, false),
            other_owner: self.has_other(tenant_id, user_id, true),
        })
    }

    fn require_current_admin(&self, actor: &AuthContext) -> Result<(), SharedStoreError> {
        if self.role_in(actor.tenant_id, actor.user_id).is_admin() {
            Ok(())
        } else {
            Err(SharedStoreError::Forbidden {
                reason: "managing memberships requires tenant admin role".to_owned(),
            })
        }
    }

    pub(super) fn revoke_tenant_access(
        &mut self,
        tenant_id: Uuid,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> u64 {
        self.device_codes.retain(|_, d| {
            d.user_id != Some(user_id) || d.tenant_id != Some(tenant_id) || d.consumed_at.is_some()
        });
        let live = |r: &&mut SessionRec| {
            r.user_id == user_id
                && r.tenant_id == tenant_id
                && r.revoked_at.is_none()
                && r.expires_at > now
        };
        let mut count = 0;
        for rec in self.sessions.values_mut().filter(live) {
            rec.revoked_at = Some(now);
            count += 1;
        }
        count
    }

    fn local_user(&self, username: &str) -> Result<LocalUser, IdentityStoreError> {
        self.local_credentials
            .get(username)
            .map(|c| local_user(username, c))
            .ok_or(IdentityStoreError::IdentityNotFound("local user"))
    }

    fn audit_account(
        &mut self,
        actor: &AuthContext,
        target: Uuid,
        event: &str,
        now: DateTime<Utc>,
    ) {
        let personal = self
            .tenants
            .keys()
            .copied()
            .find(|t| self.is_own_personal_tenant(*t, actor.user_id))
            .unwrap_or(actor.tenant_id);
        push_audit(
            self,
            personal,
            Some(actor.user_id),
            target,
            event,
            None,
            now,
        );
    }
}

fn local_user(username: &str, credential: &LocalCredential) -> LocalUser {
    LocalUser {
        user_id: credential.user_id,
        username: username.to_owned(),
        disabled: credential.disabled,
        created_at: credential.created_at,
        updated_at: credential.updated_at,
    }
}

impl InMemoryIdentityStore {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, SharedStoreError> {
        self.inner.lock().map_err(|_| backend("lock poisoned"))
    }
}

#[async_trait]
impl IdentityAdminStore for InMemoryIdentityStore {
    async fn list_members(
        &self,
        actor: &AuthContext,
    ) -> Result<Vec<TenantMember>, IdentityStoreError> {
        let inner = self.lock()?;
        inner.require_current_admin(actor)?;
        let mut out = inner
            .memberships
            .keys()
            .filter(|(t, _)| *t == actor.tenant_id)
            .map(|(t, u)| inner.member(*t, *u))
            .collect::<Result<Vec<_>, _>>()?;
        out.sort_by(|a, b| {
            let rank = |role: TenantRole| match role {
                TenantRole::Owner => 0,
                TenantRole::Admin => 1,
                TenantRole::Member => 2,
            };
            rank(a.role)
                .cmp(&rank(b.role))
                .then_with(|| a.provider.cmp(&b.provider))
                .then_with(|| a.subject.cmp(&b.subject))
        });
        Ok(out)
    }

    async fn add_member(
        &self,
        actor: &AuthContext,
        provider: &str,
        subject: &str,
        role: TenantRole,
        allow_personal: bool,
        now: DateTime<Utc>,
    ) -> Result<TenantMember, IdentityStoreError> {
        let mut inner = self.lock()?;
        inner.require_current_admin(actor)?;
        let tenant_id = actor.tenant_id;
        let personal = inner
            .tenants
            .get(&tenant_id)
            .is_some_and(|t| t.kind == "personal");
        if personal && !allow_personal {
            return Err(IdentityStoreError::Forbidden {
                reason: "members cannot be added to a personal tenant".to_owned(),
            });
        }
        let user_id = inner
            .identities
            .get(&(provider.to_owned(), subject.to_owned()))
            .copied()
            .filter(|_| provider != "local" || inner.local_credentials.contains_key(subject))
            .ok_or(IdentityStoreError::IdentityNotFound("user"))?;
        if inner.memberships.contains_key(&(tenant_id, user_id)) {
            return Err(IdentityStoreError::IdentityConflict {
                reason: "already a member; change their role instead".to_owned(),
            });
        }
        inner.check_change(actor, user_id, None, Some(role))?;
        inner.revoke_tenant_access(tenant_id, user_id, now);
        inner.removed.remove(&(tenant_id, user_id));
        inner.memberships.insert((tenant_id, user_id), role);
        inner.granted.insert((tenant_id, user_id));
        push_audit(
            &mut inner,
            tenant_id,
            Some(actor.user_id),
            user_id,
            "membership_granted",
            Some(role),
            now,
        );
        inner.member(tenant_id, user_id)
    }

    async fn set_member_role(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<TenantMember, IdentityStoreError> {
        let mut inner = self.lock()?;
        inner.require_current_admin(actor)?;
        let key = (actor.tenant_id, user_id);
        let current = inner.member(key.0, key.1)?.role;
        inner.check_change(actor, user_id, Some(current), Some(role))?;
        if current != role {
            let group = inner.tenants.get(&key.0).is_some_and(|t| t.kind == "group");
            if group && !inner.granted.contains(&key) {
                inner.overridden.insert(key);
            } else {
                inner.granted.insert(key);
            }
            inner.memberships.insert(key, role);
            push_audit(
                &mut inner,
                key.0,
                Some(actor.user_id),
                user_id,
                "membership_role_changed",
                Some(role),
                now,
            );
        }
        inner.member(key.0, key.1)
    }

    async fn remove_member(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<RemovedMembership, IdentityStoreError> {
        let mut inner = self.lock()?;
        inner.require_current_admin(actor)?;
        let key = (actor.tenant_id, user_id);
        let current = inner.member(key.0, key.1)?.role;
        inner.check_change(actor, user_id, Some(current), None)?;
        let sessions_revoked = inner.revoke_tenant_access(key.0, key.1, now);
        inner.memberships.remove(&key);
        inner.granted.remove(&key);
        inner.overridden.remove(&key);
        inner.removed.insert(key);
        push_audit(
            &mut inner,
            key.0,
            Some(actor.user_id),
            user_id,
            "membership_removed",
            None,
            now,
        );
        Ok(RemovedMembership { sessions_revoked })
    }

    async fn local_user_id(&self, username: &str) -> Result<Option<Uuid>, IdentityStoreError> {
        Ok(self
            .lock()?
            .local_credentials
            .get(username)
            .map(|c| c.user_id))
    }

    async fn local_credential_of(
        &self,
        user_id: Uuid,
    ) -> Result<Option<(String, String)>, IdentityStoreError> {
        Ok(self
            .lock()?
            .local_credentials
            .iter()
            .find(|(_, c)| c.user_id == user_id && !c.disabled)
            .map(|(name, c)| (name.clone(), c.password_hash.clone())))
    }

    async fn list_local_users(&self) -> Result<Vec<LocalUser>, IdentityStoreError> {
        let mut out: Vec<LocalUser> = self
            .lock()?
            .local_credentials
            .iter()
            .map(|(name, c)| local_user(name, c))
            .collect();
        out.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(out)
    }

    async fn create_local_user(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, IdentityStoreError> {
        let mut inner = self.lock()?;
        if inner.local_credentials.contains_key(username) {
            return Err(IdentityStoreError::IdentityConflict {
                reason: "a local user with that name already exists".to_owned(),
            });
        }
        let user_id = *inner
            .identities
            .entry(("local".to_owned(), username.to_owned()))
            .or_insert_with(Uuid::new_v4);
        inner.logins.insert(user_id, username.to_owned());
        let identity = ExternalIdentity {
            subject: username.to_owned(),
            login: username.to_owned(),
            email: None,
        };
        // Mirror PostgreSQL `sync_login_in_tx`: a newly granted personal
        // membership writes a `membership_granted` audit row (actor is the
        // user themself, as in the membership audit diff).
        let personal_slug = format!("local-user-{username}");
        let had_personal = inner.tenants.iter().any(|(tenant_id, rec)| {
            rec.slug == personal_slug && inner.memberships.contains_key(&(*tenant_id, user_id))
        });
        let personal_tenant_id = upsert_personal_tenant(&mut inner, "local", &identity, user_id);
        if !had_personal {
            push_audit(
                &mut inner,
                personal_tenant_id,
                Some(user_id),
                user_id,
                "membership_granted",
                Some(TenantRole::Owner),
                now,
            );
        }
        inner.local_credentials.insert(
            username.to_owned(),
            LocalCredential {
                user_id,
                password_hash: password_hash.to_owned(),
                disabled: false,
                created_at: now,
                updated_at: now,
            },
        );
        inner.audit_account(actor, user_id, "account_created", now);
        inner.local_user(username)
    }

    async fn set_local_password(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        change: PasswordChange<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError> {
        let mut inner = self.lock()?;
        let credential = inner
            .local_credentials
            .get_mut(username)
            .ok_or(IdentityStoreError::IdentityNotFound("local user"))?;
        let event = match change {
            PasswordChange::Reset => "password_reset",
            PasswordChange::Own { current_hash } => {
                if credential.disabled || credential.password_hash != current_hash {
                    return Err(IdentityStoreError::IdentityConflict {
                        reason: "the account changed while the password was being replaced"
                            .to_owned(),
                    });
                }
                "password_changed"
            }
        };
        password_hash.clone_into(&mut credential.password_hash);
        credential.updated_at = now;
        let user_id = credential.user_id;
        inner.revoke_all_access(user_id, now);
        inner.audit_account(actor, user_id, event, now);
        Ok(())
    }

    async fn set_local_user_disabled(
        &self,
        actor: &AuthContext,
        username: &str,
        disabled: bool,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, IdentityStoreError> {
        let mut inner = self.lock()?;
        let user = inner.local_user(username)?;
        if user.disabled == disabled {
            return Ok(user);
        }
        let id = user.user_id;
        let orphans = disabled
            && inner.memberships.iter().any(|((t, u), role)| {
                *u == id
                    && role.is_admin()
                    && !inner.is_own_personal_tenant(*t, id)
                    && (!inner.has_other(*t, id, false)
                        || (*role == TenantRole::Owner && !inner.has_other(*t, id, true)))
            });
        if orphans {
            return Err(IdentityStoreError::IdentityConflict {
                reason: "the account is the last admin or owner of a tenant".to_owned(),
            });
        }
        if let Some(c) = inner.local_credentials.get_mut(username) {
            c.disabled = disabled;
            c.updated_at = now;
        }
        let event = if disabled {
            inner.revoke_all_access(id, now);
            "account_disabled"
        } else {
            "account_enabled"
        };
        inner.audit_account(actor, id, event, now);
        inner.local_user(username)
    }

    async fn create_local_session(
        &self,
        username: &str,
        verified_hash: &str,
        session: &NewSession,
    ) -> Result<bool, IdentityStoreError> {
        let mut inner = self.lock()?;
        let current = inner.local_credentials.get(username).is_some_and(|c| {
            c.user_id == session.user_id && !c.disabled && c.password_hash == verified_hash
        });
        if current {
            inner.sessions.insert(
                session.token_sha256.as_str().to_owned(),
                SessionRec {
                    user_id: session.user_id,
                    tenant_id: session.tenant_id,
                    kind: session.kind,
                    expires_at: session.expires_at,
                    revoked_at: None,
                    created_at: session.created_at,
                },
            );
        }
        Ok(current)
    }
}
