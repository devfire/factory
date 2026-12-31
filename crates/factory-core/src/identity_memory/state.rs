//! In-memory backing records and shared state helpers for [`super::InMemoryIdentityStore`].

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::SharedStoreError;
use crate::identity::{
    MembershipAuditEvent, NewAuthRequest, SessionKind, TenantMembershipInfo, TenantRole,
};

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

    pub(super) fn memberships_of(&self, user_id: Uuid) -> Vec<TenantMembershipInfo> {
        let mut out: Vec<TenantMembershipInfo> = self
            .memberships
            .iter()
            .filter(|((_, u), _)| *u == user_id)
            .filter_map(|((t, _), role)| {
                self.tenants.get(t).map(|rec| TenantMembershipInfo {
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

pub(super) fn backend(message: impl Into<String>) -> SharedStoreError {
    SharedStoreError::Backend {
        message: message.into(),
        source: None,
    }
}
