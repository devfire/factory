//! In-memory [`IdentityStore`] for tests and the fake-provider harness.
//! Mirrors the PostgreSQL semantics of `factory-store-pg` closely enough for
//! handler-level tests; production always uses PostgreSQL.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::error::StoreError;
use crate::identity::{
    ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, ExternalIdentity, GroupSync, IdentityStore,
    NewAuthRequest, NewDeviceCode, NewSession, ResolvedSession, SessionKind, SyncOutcome,
    TenantMembershipInfo, TenantRole,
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
}

#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) logins: HashMap<Uuid, String>,
    pub(crate) identities: HashMap<(String, String), Uuid>,
    pub(crate) tenants: HashMap<Uuid, TenantRec>,
    pub(crate) memberships: HashMap<(Uuid, Uuid), TenantRole>,
    pub(crate) sessions: HashMap<String, SessionRec>,
    pub(crate) auth_requests: HashMap<String, (NewAuthRequest, DateTime<Utc>)>,
    pub(crate) device_codes: HashMap<String, DeviceRec>,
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
        out.sort_by_key(|m| match m.role {
            TenantRole::Owner => 0,
            TenantRole::Admin => 1,
            TenantRole::Member => 2,
        });
        out
    }
}

fn backend(message: impl Into<String>) -> StoreError {
    StoreError::Backend {
        message: message.into(),
        source: None,
    }
}

#[async_trait]
impl IdentityStore for InMemoryIdentityStore {
    async fn sync_login(
        &self,
        provider: &str,
        identity: &ExternalIdentity,
        groups: &[GroupSync],
        _now: DateTime<Utc>,
    ) -> Result<SyncOutcome, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let key = (provider.to_owned(), identity.subject.clone());
        let user_id = *inner.identities.entry(key).or_insert_with(Uuid::new_v4);
        inner.logins.insert(user_id, identity.login.clone());

        // Personal tenant (owner membership).
        let personal_slug = format!("{provider}-user-{}", identity.subject);
        let personal_tenant_id = match inner
            .tenants
            .iter()
            .find(|(_, t)| t.slug == personal_slug)
            .map(|(id, _)| *id)
        {
            Some(id) => id,
            None => {
                let id = Uuid::new_v4();
                inner.tenants.insert(
                    id,
                    TenantRec {
                        slug: personal_slug,
                        display_name: identity.login.clone(),
                        kind: "personal".to_owned(),
                        source_provider: Some(provider.to_owned()),
                        source_group_id: Some(identity.subject.clone()),
                    },
                );
                id
            }
        };
        inner
            .memberships
            .insert((personal_tenant_id, user_id), TenantRole::Owner);

        // Remove stale group memberships for this provider.
        let wanted: Vec<String> = groups.iter().map(|g| g.external_group_id.clone()).collect();
        let stale: Vec<Uuid> = inner
            .memberships
            .keys()
            .filter(|(_, u)| *u == user_id)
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
        }

        for group in groups {
            let slug = format!("{provider}-org-{}", group.external_group_id);
            let tenant_id = match inner
                .tenants
                .iter()
                .find(|(_, t)| {
                    t.source_provider.as_deref() == Some(provider)
                        && t.source_group_id.as_deref() == Some(group.external_group_id.as_str())
                })
                .map(|(id, _)| *id)
            {
                Some(id) => id,
                None => {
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
                }
            };
            inner.memberships.insert((tenant_id, user_id), group.role);
        }

        let memberships = Self::memberships_of(&inner, user_id);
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
    ) -> Result<Option<ResolvedSession>, StoreError> {
        let inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let rec = match inner.sessions.get(token_sha256.as_str()) {
            Some(r) if r.expires_at > now && r.revoked_at.is_none() => r.clone(),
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

    async fn create_session(&self, session: &NewSession) -> Result<(), StoreError> {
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
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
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
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let old = inner
            .sessions
            .get(old_token_sha256.as_str())
            .filter(|r| r.expires_at > now && r.revoked_at.is_none())
            .ok_or_else(|| backend("session not found"))?;
        if old.user_id != new_session.user_id
            || !inner
                .memberships
                .contains_key(&(new_session.tenant_id, new_session.user_id))
        {
            return Err(backend("not a tenant member"));
        }
        if let Some(rec) = inner.sessions.get_mut(old_token_sha256.as_str()) {
            rec.revoked_at = Some(now);
        }
        inner.sessions.insert(
            new_session.token_sha256.as_str().to_owned(),
            SessionRec {
                user_id: new_session.user_id,
                tenant_id: new_session.tenant_id,
                kind: new_session.kind,
                expires_at: new_session.expires_at,
                revoked_at: None,
                created_at: new_session.created_at,
            },
        );
        Ok(())
    }

    async fn create_auth_request(&self, request: &NewAuthRequest) -> Result<(), StoreError> {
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
    ) -> Result<Option<ConsumedAuthRequest>, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        match inner.auth_requests.remove(state_sha256.as_str()) {
            Some((req, _)) if req.expires_at > now => Ok(Some(ConsumedAuthRequest {
                code_verifier: req.code_verifier,
                next: req.next,
            })),
            _ => Ok(None),
        }
    }

    async fn create_device_code(&self, code: &NewDeviceCode) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        if inner
            .device_codes
            .values()
            .any(|d| d.user_code == code.user_code)
        {
            return Err(backend("device user_code conflict"));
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
            },
        );
        Ok(())
    }

    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeInfo>, StoreError> {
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
            }))
    }

    async fn authorize_device_code(
        &self,
        user_code: &str,
        user_id: Uuid,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        match inner
            .device_codes
            .values_mut()
            .find(|d| d.user_code == user_code)
        {
            Some(rec) if rec.consumed_at.is_none() && rec.expires_at > now => {
                rec.authorized_at = Some(now);
                rec.user_id = Some(user_id);
                rec.tenant_id = Some(tenant_id);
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
    ) -> Result<DevicePoll, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let key = device_code_sha256.as_str().to_owned();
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
            let (uid, tid) = (
                rec.user_id.unwrap_or(new_session.user_id),
                rec.tenant_id.unwrap_or(new_session.tenant_id),
            );
            rec.consumed_at = Some(now);
            inner.sessions.insert(
                new_session.token_sha256.as_str().to_owned(),
                SessionRec {
                    user_id: uid,
                    tenant_id: tid,
                    kind: new_session.kind,
                    expires_at: new_session.expires_at,
                    revoked_at: None,
                    created_at: new_session.created_at,
                },
            );
            return Ok(DevicePoll::Authorized);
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
    ) -> Result<Vec<TenantMembershipInfo>, StoreError> {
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
    ) -> Result<Uuid, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| backend("lock poisoned"))?;
        let tenant_id = inner
            .tenants
            .iter()
            .find(|(id, t)| t.slug == tenant_ref || id.to_string() == tenant_ref)
            .map(|(id, _)| *id)
            .ok_or_else(|| backend("tenant not found"))?;
        let key = (provider.to_owned(), subject.to_owned());
        let user_id = *inner.identities.entry(key).or_insert_with(Uuid::new_v4);
        inner.logins.entry(user_id).or_default();
        inner.memberships.insert((tenant_id, user_id), role);
        Ok(user_id)
    }

    async fn purge_identity_transients(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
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
