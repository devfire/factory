//! In-memory [`IdentityStore`] for tests and the fake-provider harness.
//! Mirrors the PostgreSQL semantics of `factory-store-pg` closely enough for
//! handler-level tests; production always uses PostgreSQL.

use std::sync::Arc;
use std::sync::Mutex as StdMutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use self::login::upsert_personal_tenant;
use self::state::{Inner, LocalCredential, SessionRec, TenantRec, backend, push_audit};
use crate::error::IdentityStoreError;
use crate::identity::{
    AuthContext, ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, ExternalIdentity, GroupSync,
    IdentityStore, MembershipAuditCursor, MembershipAuditEvent, NewAuthRequest, NewDeviceCode,
    NewSession, ResolvedSession, SessionKind, SyncOutcome, TenantMembershipInfo, TenantRole,
};
use crate::ids::Sha256Hex;

/// In-memory identity store (test support; not for production deployments).
#[derive(Clone, Default)]
pub struct InMemoryIdentityStore {
    pub(crate) inner: Arc<StdMutex<Inner>>,
}

impl InMemoryIdentityStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next `count` `resolve_session` calls fail like an
    /// unreachable backend.
    ///
    /// # Panics
    ///
    /// Panics when the store lock is poisoned.
    #[allow(clippy::unwrap_used)]
    pub fn fail_next_resolve_sessions(&self, count: usize) {
        self.inner.lock().unwrap().resolve_session_failures = count;
    }

    /// Makes the next `count` `revoke_session` calls fail like an
    /// unreachable backend.
    ///
    /// # Panics
    ///
    /// Panics when the store lock is poisoned.
    #[allow(clippy::unwrap_used)]
    pub fn fail_next_revoke_sessions(&self, count: usize) {
        self.inner.lock().unwrap().revoke_session_failures = count;
    }

    /// Creates a GitHub user + personal tenant + CLI session for `raw_token`.
    #[must_use]
    pub fn seed_cli_session(
        &self,
        subject: &str,
        login: &str,
        raw_token: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Uuid {
        self.seed_session(subject, login, raw_token, SessionKind::Cli, expires_at, now)
    }

    /// Like [`Self::seed_cli_session`] with an explicit session kind.
    #[must_use]
    pub fn seed_session(
        &self,
        subject: &str,
        login: &str,
        raw_token: &str,
        kind: SessionKind,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Uuid {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let user_id = Uuid::new_v4();
        inner
            .identities
            .insert(("github".to_owned(), subject.to_owned()), user_id);
        inner.logins.insert(user_id, login.to_owned());
        let tenant_id = Uuid::new_v4();
        inner.tenants.insert(
            tenant_id,
            TenantRec {
                slug: format!("github-user-{subject}"),
                display_name: login.to_owned(),
                kind: "personal".to_owned(),
                source_provider: Some("github".to_owned()),
                source_group_id: Some(subject.to_owned()),
            },
        );
        inner
            .memberships
            .insert((tenant_id, user_id), TenantRole::Owner);
        inner.sessions.insert(
            Sha256Hex::digest_bytes(raw_token.as_bytes())
                .as_str()
                .to_owned(),
            SessionRec {
                user_id,
                tenant_id,
                kind,
                expires_at,
                revoked_at: None,
                created_at: now,
            },
        );
        user_id
    }
}

#[async_trait]
impl IdentityStore for InMemoryIdentityStore {
    async fn sync_login(
        &self,
        provider: &str,
        identity: &ExternalIdentity,
        groups: &[GroupSync],
        now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner.sync_login(provider, identity, groups, now))
    }

    async fn resolve_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ResolvedSession>, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        if inner.resolve_session_failures > 0 {
            inner.resolve_session_failures -= 1;
            return Err(backend("injected resolve_session failure").into());
        }
        let rec = match inner.sessions.get(token_sha256.as_str()) {
            Some(r)
                if r.expires_at > now
                    && r.revoked_at.is_none()
                    && !inner.is_disabled(r.user_id) =>
            {
                r.clone()
            }
            _ => return Ok(None),
        };
        let tenant = inner.tenants.get(&rec.tenant_id);
        let Some(role) = inner
            .memberships
            .get(&(rec.tenant_id, rec.user_id))
            .copied()
        else {
            return Ok(None);
        };
        Ok(Some(ResolvedSession {
            user_id: rec.user_id,
            tenant_id: rec.tenant_id,
            tenant_slug: tenant.map_or_else(String::new, |t| t.slug.clone()),
            role,
            login: inner.logins.get(&rec.user_id).cloned().unwrap_or_default(),
            kind: rec.kind,
            expires_at: rec.expires_at,
        }))
    }

    async fn create_session(&self, session: &NewSession) -> Result<(), IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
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
        Ok(())
    }

    async fn revoke_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        if inner.revoke_session_failures > 0 {
            inner.revoke_session_failures -= 1;
            return Err(backend("injected revoke_session failure").into());
        }
        if let Some(rec) = inner.sessions.get_mut(token_sha256.as_str()) {
            rec.revoked_at = Some(now);
        }
        Ok(())
    }

    async fn rotate_session(
        &self,
        old_token_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let old = inner
            .sessions
            .get(old_token_sha256.as_str())
            .filter(|r| r.expires_at > now && r.revoked_at.is_none())
            .ok_or_else(|| IdentityStoreError::Forbidden {
                reason: "session not found".to_owned(),
            })?;
        if old.user_id != new_session.user_id
            || !inner
                .memberships
                .contains_key(&(new_session.tenant_id, new_session.user_id))
        {
            return Err(IdentityStoreError::Forbidden {
                reason: "not a tenant member".to_owned(),
            });
        }
        let expires_at = new_session.expires_at.min(old.expires_at);
        if let Some(rec) = inner.sessions.get_mut(old_token_sha256.as_str()) {
            rec.revoked_at = Some(now);
        }
        inner.sessions.insert(
            new_session.token_sha256.as_str().to_owned(),
            SessionRec {
                user_id: new_session.user_id,
                tenant_id: new_session.tenant_id,
                kind: new_session.kind,
                expires_at,
                revoked_at: None,
                created_at: new_session.created_at,
            },
        );
        Ok(())
    }

    async fn create_auth_request(
        &self,
        request: &NewAuthRequest,
    ) -> Result<(), IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        inner.auth_requests.insert(
            request.state_sha256.as_str().to_owned(),
            (request.clone(), request.created_at),
        );
        Ok(())
    }

    async fn consume_auth_request(
        &self,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedAuthRequest>, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        match inner.auth_requests.remove(state_sha256.as_str()) {
            Some((req, _)) if req.expires_at > now => Ok(Some(ConsumedAuthRequest {
                code_verifier: req.code_verifier,
                next: req.next,
            })),
            _ => Ok(None),
        }
    }

    async fn create_device_code(&self, code: &NewDeviceCode) -> Result<(), IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        inner.create_device_code(code)
    }

    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeInfo>, IdentityStoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner.get_device_code_by_user_code(user_code))
    }

    async fn authorize_device_code(
        &self,
        user_code: &str,
        user_id: Uuid,
        tenant_id: Uuid,
        approver_session_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner.authorize_device_code(
            user_code,
            user_id,
            tenant_id,
            approver_session_expires_at,
            now,
        ))
    }

    async fn poll_device_code(
        &self,
        device_code_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<DevicePoll, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner.poll_device_code(device_code_sha256, new_session, now))
    }

    async fn list_user_tenants(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembershipInfo>, IdentityStoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner.memberships_of(user_id))
    }

    async fn grant_tenant_access(
        &self,
        tenant_ref: &str,
        provider: &str,
        subject: &str,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<Uuid, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        inner.grant_tenant_access(tenant_ref, provider, subject, role, now)
    }

    async fn revoke_user_sessions(
        &self,
        actor: &AuthContext,
        target_user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<u64, IdentityStoreError> {
        if actor.user_id == target_user_id {
            return Err(IdentityStoreError::Forbidden {
                reason: "cannot revoke own sessions (use logout)".to_owned(),
            });
        }
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        inner.revoke_user_sessions(actor, target_user_id, now)
    }

    async fn list_membership_audit(
        &self,
        actor: &AuthContext,
        limit: u32,
        after: Option<MembershipAuditCursor>,
    ) -> Result<Vec<MembershipAuditEvent>, IdentityStoreError> {
        actor.require_admin("listing membership audit")?;
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner.list_membership_audit(actor, limit, after))
    }

    async fn upsert_local_user(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError> {
        let outcome = self
            .sync_login(
                "local",
                &ExternalIdentity {
                    subject: username.to_owned(),
                    login: username.to_owned(),
                    email: None,
                },
                &[],
                now,
            )
            .await?;
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let created_at = inner
            .local_credentials
            .get(username)
            .map_or(now, |c| c.created_at);
        inner.local_credentials.insert(
            username.to_owned(),
            LocalCredential {
                user_id: outcome.user_id,
                password_hash: password_hash.to_owned(),
                disabled: false,
                created_at,
                updated_at: now,
            },
        );
        inner.revoke_all_access(outcome.user_id, now);
        Ok(outcome)
    }

    async fn local_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, IdentityStoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner
            .local_credentials
            .get(username)
            .filter(|c| !c.disabled)
            .map(|c| c.password_hash.clone()))
    }

    async fn insert_local_user_if_absent(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError> {
        let outcome = self
            .sync_login(
                "local",
                &ExternalIdentity {
                    subject: username.to_owned(),
                    login: username.to_owned(),
                    email: None,
                },
                &[],
                now,
            )
            .await?;
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        if inner.local_credentials.contains_key(username) {
            return Ok(false);
        }
        inner.local_credentials.insert(
            username.to_owned(),
            LocalCredential {
                user_id: outcome.user_id,
                password_hash: password_hash.to_owned(),
                disabled: false,
                created_at: now,
                updated_at: now,
            },
        );
        Ok(true)
    }

    async fn has_local_user(&self) -> Result<bool, IdentityStoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(!inner.local_credentials.is_empty())
    }

    async fn purge_identity_transients(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let lim = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        let before = inner.sessions.len();
        inner.sessions.retain(|_, r| r.expires_at > now);
        let removed = (before - inner.sessions.len()).min(lim) as u64;
        inner.auth_requests.retain(|_, (r, _)| r.expires_at > now);
        inner.device_codes.retain(|_, d| d.expires_at > now);
        Ok(removed)
    }
}

mod admin;
mod device;
mod login;
mod state;
#[cfg(test)]
mod tests;
