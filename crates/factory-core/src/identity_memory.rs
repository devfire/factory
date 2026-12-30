//! In-memory [`IdentityStore`] for tests and the fake-provider harness.
//! Mirrors the PostgreSQL semantics of `factory-store-pg` closely enough for
//! handler-level tests; production always uses PostgreSQL.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::error::{IdentityStoreError, SharedStoreError};
use crate::identity::{
    AuthContext, ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, ExternalIdentity, GroupSync,
    IdentityStore, MembershipAuditCursor, MembershipAuditEvent, NewAuthRequest, NewDeviceCode,
    NewSession, ResolvedSession, SessionKind, SyncOutcome, TenantMembershipInfo, TenantRole,
};
use crate::ids::Sha256Hex;

#[derive(Clone)]
pub(crate) struct TenantRec {
    pub(crate) slug: String,
    pub(crate) display_name: String,
    pub(crate) kind: String,
    pub(crate) source_provider: Option<String>,
    pub(crate) source_group_id: Option<String>,
}

#[derive(Clone)]
pub(crate) struct SessionRec {
    pub(crate) user_id: Uuid,
    pub(crate) tenant_id: Uuid,
    pub(crate) kind: SessionKind,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) revoked_at: Option<DateTime<Utc>>,
    #[allow(dead_code)]
    pub(crate) created_at: DateTime<Utc>,
}

#[derive(Clone)]
pub(crate) struct DeviceRec {
    pub(crate) user_code: String,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) interval_secs: i64,
    pub(crate) next_poll_at: DateTime<Utc>,
    pub(crate) authorized_at: Option<DateTime<Utc>>,
    pub(crate) consumed_at: Option<DateTime<Utc>>,
    pub(crate) user_id: Option<Uuid>,
    pub(crate) tenant_id: Option<Uuid>,
    pub(crate) approver_session_expires_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) logins: HashMap<Uuid, String>,
    pub(crate) identities: HashMap<(String, String), Uuid>,
    pub(crate) tenants: HashMap<Uuid, TenantRec>,
    pub(crate) memberships: HashMap<(Uuid, Uuid), TenantRole>,
    /// Keys of `memberships` set by an operator grant rather than login sync.
    pub(crate) granted: HashSet<(Uuid, Uuid)>,
    /// Keys of `memberships` whose role an administrator pinned.
    pub(crate) overridden: HashSet<(Uuid, Uuid)>,
    /// Memberships an administrator removed; sync does not recreate them.
    pub(crate) removed: HashSet<(Uuid, Uuid)>,
    pub(crate) local_credentials: HashMap<String, LocalCredential>,
    pub(crate) sessions: HashMap<String, SessionRec>,
    pub(crate) auth_requests: HashMap<String, (NewAuthRequest, DateTime<Utc>)>,
    pub(crate) device_codes: HashMap<String, DeviceRec>,
    pub(crate) audit: Vec<MembershipAuditEvent>,
    pub(crate) resolve_session_failures: usize,
    pub(crate) revoke_session_failures: usize,
}

#[derive(Clone)]
pub(crate) struct LocalCredential {
    pub(crate) user_id: Uuid,
    pub(crate) password_hash: String,
    pub(crate) disabled: bool,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) updated_at: DateTime<Utc>,
}

impl Inner {
    pub(crate) fn is_disabled(&self, user_id: Uuid) -> bool {
        self.local_credentials
            .values()
            .any(|c| c.user_id == user_id && c.disabled)
    }

    /// Whether the user can sign in: a non-local identity, or an enabled
    /// local credential. Members who cannot sign in must not count as
    /// someone else who could act (mirrors the PostgreSQL predicate).
    pub(crate) fn can_sign_in(&self, user_id: Uuid) -> bool {
        self.identities
            .iter()
            .any(|((provider, _), u)| *u == user_id && provider != "local")
            || self
                .local_credentials
                .values()
                .any(|c| c.user_id == user_id && !c.disabled)
    }

    /// Ends sessions and unredeemed device approvals of a user.
    pub(crate) fn revoke_all_access(&mut self, user_id: Uuid, now: DateTime<Utc>) {
        self.device_codes
            .retain(|_, d| d.user_id != Some(user_id) || d.consumed_at.is_some());
        for rec in self
            .sessions
            .values_mut()
            .filter(|r| r.user_id == user_id && r.revoked_at.is_none())
        {
            rec.revoked_at = Some(now);
        }
    }
}

pub(crate) fn push_audit(
    inner: &mut Inner,
    tenant_id: Uuid,
    actor: Option<Uuid>,
    target: Uuid,
    event_type: &str,
    role: Option<TenantRole>,
    now: DateTime<Utc>,
) {
    let id = i64::try_from(inner.audit.len() + 1).unwrap_or(i64::MAX);
    inner.audit.push(MembershipAuditEvent {
        id,
        tenant_id,
        actor_user_id: actor,
        target_user_id: target,
        event_type: event_type.to_owned(),
        role,
        created_at: now,
    });
}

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

    fn memberships_of(inner: &Inner, user_id: Uuid) -> Vec<TenantMembershipInfo> {
        let mut out: Vec<TenantMembershipInfo> = inner
            .memberships
            .iter()
            .filter(|((_, u), _)| *u == user_id)
            .filter_map(|((t, _), role)| {
                inner.tenants.get(t).map(|rec| TenantMembershipInfo {
                    tenant_id: *t,
                    slug: rec.slug.clone(),
                    display_name: rec.display_name.clone(),
                    kind: rec.kind.clone(),
                    role: *role,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            let rank = |role: TenantRole| match role {
                TenantRole::Owner => 0,
                TenantRole::Admin => 1,
                TenantRole::Member => 2,
            };
            rank(a.role)
                .cmp(&rank(b.role))
                .then_with(|| a.slug.cmp(&b.slug))
                .then_with(|| a.tenant_id.cmp(&b.tenant_id))
        });
        out
    }
}

fn backend(message: impl Into<String>) -> SharedStoreError {
    SharedStoreError::Backend {
        message: message.into(),
        source: None,
    }
}

fn upsert_personal_tenant(
    inner: &mut Inner,
    provider: &str,
    identity: &ExternalIdentity,
    user_id: Uuid,
) -> Uuid {
    let personal_slug = format!("{provider}-user-{}", identity.subject);
    let existing_personal = inner
        .tenants
        .iter()
        .find(|(_, t)| t.slug == personal_slug)
        .map(|(id, _)| *id);
    if let Some(id) = existing_personal
        && let Some(rec) = inner.tenants.get_mut(&id)
    {
        rec.display_name.clone_from(&identity.login);
    }
    let personal_tenant_id = if let Some(id) = existing_personal {
        id
    } else {
        let id = Uuid::new_v4();
        inner.tenants.insert(
            id,
            TenantRec {
                slug: personal_slug,
                display_name: identity.login.clone(),
                kind: "personal".to_owned(),
                source_provider: None,
                source_group_id: None,
            },
        );
        id
    };
    inner
        .memberships
        .insert((personal_tenant_id, user_id), TenantRole::Owner);
    inner.granted.remove(&(personal_tenant_id, user_id));
    personal_tenant_id
}

#[async_trait]
impl IdentityStore for InMemoryIdentityStore {
    async fn sync_login(
        &self,
        provider: &str,
        identity: &ExternalIdentity,
        groups: &[GroupSync],
        _now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let key = (provider.to_owned(), identity.subject.clone());
        let user_id = *inner.identities.entry(key).or_insert_with(Uuid::new_v4);
        inner.logins.insert(user_id, identity.login.clone());
        let before: HashMap<Uuid, TenantRole> = inner
            .memberships
            .iter()
            .filter(|((_, u), _)| *u == user_id)
            .map(|((t, _), r)| (*t, *r))
            .collect();

        let personal_tenant_id = upsert_personal_tenant(&mut inner, provider, identity, user_id);

        // Remove stale group memberships for this provider, except grants.
        let wanted: Vec<String> = groups.iter().map(|g| g.external_group_id.clone()).collect();
        let stale: Vec<Uuid> = inner
            .memberships
            .keys()
            .filter(|key| key.1 == user_id && !inner.granted.contains(key))
            .filter_map(|(t, _)| inner.tenants.get(t).map(|rec| (*t, rec)))
            .filter(|(_, rec)| {
                rec.source_provider.as_deref() == Some(provider)
                    && rec.kind == "group"
                    && !rec
                        .source_group_id
                        .as_ref()
                        .is_some_and(|g| wanted.contains(g))
            })
            .map(|(t, _)| t)
            .collect();
        for t in stale {
            inner.memberships.remove(&(t, user_id));
            inner.overridden.remove(&(t, user_id));
            // Revoke live sessions for removed tenants so re-adding the
            // user cannot resurrect previously orphaned tokens.
            for rec in inner
                .sessions
                .values_mut()
                .filter(|r| r.user_id == user_id && r.tenant_id == t && r.revoked_at.is_none())
            {
                rec.revoked_at = Some(_now);
            }
            // Drop unredeemed approvals for the removed tenant too: the
            // approver lost access, so a later poll must not mint a session.
            inner.device_codes.retain(|_, d| {
                d.user_id != Some(user_id) || d.tenant_id != Some(t) || d.consumed_at.is_some()
            });
        }

        for group in groups {
            let slug = format!("{provider}-org-{}", group.external_group_id);
            let existing_group = inner
                .tenants
                .iter()
                .find(|(_, t)| {
                    t.source_provider.as_deref() == Some(provider)
                        && t.source_group_id.as_deref() == Some(group.external_group_id.as_str())
                })
                .map(|(id, _)| *id);
            if let Some(id) = existing_group
                && let Some(rec) = inner.tenants.get_mut(&id)
            {
                rec.display_name.clone_from(&group.name);
            }
            let tenant_id = if let Some(id) = existing_group {
                id
            } else {
                let id = Uuid::new_v4();
                inner.tenants.insert(
                    id,
                    TenantRec {
                        slug,
                        display_name: group.name.clone(),
                        kind: "group".to_owned(),
                        source_provider: Some(provider.to_owned()),
                        source_group_id: Some(group.external_group_id.clone()),
                    },
                );
                id
            };
            let key = (tenant_id, user_id);
            if !inner.granted.contains(&key)
                && !inner.overridden.contains(&key)
                && !inner.removed.contains(&key)
            {
                inner.memberships.insert((tenant_id, user_id), group.role);
            }
        }

        let memberships = Self::memberships_of(&inner, user_id);
        let after: HashMap<Uuid, TenantRole> =
            memberships.iter().map(|m| (m.tenant_id, m.role)).collect();
        for (tenant_id, event, role) in crate::identity::membership_audit_diff(&before, &after) {
            push_audit(
                &mut inner,
                tenant_id,
                Some(user_id),
                user_id,
                event,
                role,
                _now,
            );
        }
        Ok(SyncOutcome {
            user_id,
            personal_tenant_id,
            memberships,
        })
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
        if inner
            .device_codes
            .values()
            .any(|d| d.user_code == code.user_code)
        {
            return Err(backend("device user_code conflict").into());
        }
        inner.device_codes.insert(
            code.device_code_sha256.as_str().to_owned(),
            DeviceRec {
                user_code: code.user_code.clone(),
                expires_at: code.expires_at,
                interval_secs: code.interval_secs,
                next_poll_at: code.next_poll_at,
                authorized_at: None,
                consumed_at: None,
                user_id: None,
                tenant_id: None,
                approver_session_expires_at: None,
            },
        );
        Ok(())
    }

    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeInfo>, IdentityStoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(inner
            .device_codes
            .values()
            .find(|d| d.user_code == user_code)
            .map(|d| DeviceCodeInfo {
                user_code: d.user_code.clone(),
                expires_at: d.expires_at,
                authorized_at: d.authorized_at,
                consumed_at: d.consumed_at,
                user_id: d.user_id,
                tenant_id: d.tenant_id,
                approver_session_expires_at: d.approver_session_expires_at,
            }))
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
        match inner
            .device_codes
            .values_mut()
            .find(|d| d.user_code == user_code)
        {
            Some(rec)
                if rec.consumed_at.is_none()
                    && rec.authorized_at.is_none()
                    && rec.expires_at > now =>
            {
                rec.authorized_at = Some(now);
                rec.user_id = Some(user_id);
                rec.tenant_id = Some(tenant_id);
                rec.approver_session_expires_at = Some(approver_session_expires_at);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn poll_device_code(
        &self,
        device_code_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<DevicePoll, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let key = device_code_sha256.as_str().to_owned();
        // Validate an authorized approval (complete ids + current
        // membership) before taking the mutable borrow below.
        if let Some(peek) = inner.device_codes.get(&key)
            && peek.authorized_at.is_some()
            && peek.consumed_at.is_none()
            && peek.expires_at > now
        {
            let (Some(uid), Some(tid)) = (peek.user_id, peek.tenant_id) else {
                return Ok(DevicePoll::Denied);
            };
            if !inner.memberships.contains_key(&(tid, uid)) || inner.is_disabled(uid) {
                return Ok(DevicePoll::Denied);
            }
            // The approval is only as fresh as the session that signed it.
            if let Some(cap) = peek.approver_session_expires_at
                && cap <= now
            {
                return Ok(DevicePoll::Denied);
            }
        }
        let Some(rec) = inner.device_codes.get_mut(&key) else {
            return Ok(DevicePoll::Unknown);
        };
        if rec.consumed_at.is_some() {
            return Ok(DevicePoll::Consumed);
        }
        if rec.expires_at <= now {
            return Ok(DevicePoll::Expired);
        }
        if rec.authorized_at.is_some() {
            // Validated above: authorized implies Some ids + membership
            // and a live approving-session cap.
            let (uid, tid) = (rec.user_id, rec.tenant_id);
            let (Some(uid), Some(tid)) = (uid, tid) else {
                return Ok(DevicePoll::Denied);
            };
            let expires_at = match rec.approver_session_expires_at {
                Some(cap) => new_session.expires_at.min(cap),
                None => new_session.expires_at,
            };
            rec.consumed_at = Some(now);
            inner.sessions.insert(
                new_session.token_sha256.as_str().to_owned(),
                SessionRec {
                    user_id: uid,
                    tenant_id: tid,
                    kind: new_session.kind,
                    expires_at,
                    revoked_at: None,
                    created_at: new_session.created_at,
                },
            );
            return Ok(DevicePoll::Authorized { expires_at });
        }
        if now < rec.next_poll_at {
            rec.interval_secs = (rec.interval_secs * 2).min(60);
            rec.next_poll_at = now + Duration::seconds(rec.interval_secs);
            let interval = rec.interval_secs;
            return Ok(DevicePoll::SlowDown {
                interval_secs: interval,
            });
        }
        rec.next_poll_at = now + Duration::seconds(rec.interval_secs);
        Ok(DevicePoll::Pending)
    }

    async fn list_user_tenants(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembershipInfo>, IdentityStoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        Ok(Self::memberships_of(&inner, user_id))
    }

    async fn grant_tenant_access(
        &self,
        tenant_ref: &str,
        provider: &str,
        subject: &str,
        role: TenantRole,
        _now: DateTime<Utc>,
    ) -> Result<Uuid, IdentityStoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let tenant_id = inner
            .tenants
            .iter()
            .find(|(id, t)| t.slug == tenant_ref || id.to_string() == tenant_ref)
            .map(|(id, _)| *id)
            .ok_or_else(|| IdentityStoreError::TenantNotFound(tenant_ref.to_owned()))?;
        let key = (provider.to_owned(), subject.to_owned());
        let user_id = *inner.identities.entry(key).or_insert_with(Uuid::new_v4);
        inner.logins.entry(user_id).or_default();
        inner.memberships.insert((tenant_id, user_id), role);
        inner.granted.insert((tenant_id, user_id));
        inner.overridden.remove(&(tenant_id, user_id));
        inner.removed.remove(&(tenant_id, user_id));
        push_audit(
            &mut inner,
            tenant_id,
            None,
            user_id,
            "membership_granted",
            Some(role),
            _now,
        );
        Ok(user_id)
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
        if !inner
            .memberships
            .get(&(actor.tenant_id, actor.user_id))
            .is_some_and(TenantRole::is_admin)
        {
            return Err(IdentityStoreError::Forbidden {
                reason: "revoking sessions requires tenant admin role".to_owned(),
            });
        }
        let count = inner.revoke_tenant_access(actor.tenant_id, target_user_id, now);
        if count > 0 {
            push_audit(
                &mut inner,
                actor.tenant_id,
                Some(actor.user_id),
                target_user_id,
                "sessions_revoked",
                None,
                now,
            );
        }
        Ok(count)
    }

    async fn list_membership_audit(
        &self,
        actor: &AuthContext,
        limit: u32,
        after: Option<MembershipAuditCursor>,
    ) -> Result<Vec<MembershipAuditEvent>, IdentityStoreError> {
        actor.require_admin("listing membership audit")?;
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let mut out: Vec<MembershipAuditEvent> = inner
            .audit
            .iter()
            .filter(|e| e.tenant_id == actor.tenant_id)
            .filter(|e| after.is_none_or(|c| (e.created_at, e.id) < (c.created_at, c.id)))
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        out.truncate(usize::try_from(limit.clamp(1, 201)).unwrap_or(201));
        Ok(out)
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

impl InMemoryIdentityStore {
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
            crate::ids::Sha256Hex::digest_bytes(raw_token.as_bytes())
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

mod admin;
#[cfg(test)]
mod tests;
