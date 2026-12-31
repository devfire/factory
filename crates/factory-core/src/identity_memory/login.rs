//! Login synchronization, break-glass grants, and membership audit helpers for [`super::InMemoryIdentityStore`].

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::state::{Inner, TenantRec, push_audit};
use crate::error::IdentityStoreError;
use crate::identity::{
    AuthContext, ExternalIdentity, GroupSync, MembershipAuditCursor, MembershipAuditEvent,
    SyncOutcome, TenantRole,
};

pub(super) fn upsert_personal_tenant(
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

impl Inner {
    pub(super) fn sync_login(
        &mut self,
        provider: &str,
        identity: &ExternalIdentity,
        groups: &[GroupSync],
        now: DateTime<Utc>,
    ) -> SyncOutcome {
        let key = (provider.to_owned(), identity.subject.clone());
        let user_id = *self.identities.entry(key).or_insert_with(Uuid::new_v4);
        self.logins.insert(user_id, identity.login.clone());
        let before: HashMap<Uuid, TenantRole> = self
            .memberships
            .iter()
            .filter(|((_, u), _)| *u == user_id)
            .map(|((t, _), r)| (*t, *r))
            .collect();

        let personal_tenant_id = upsert_personal_tenant(self, provider, identity, user_id);

        // Remove stale group memberships for this provider, except grants.
        let wanted: Vec<String> = groups.iter().map(|g| g.external_group_id.clone()).collect();
        let stale: Vec<Uuid> = self
            .memberships
            .keys()
            .filter(|key| key.1 == user_id && !self.granted.contains(key))
            .filter_map(|(t, _)| self.tenants.get(t).map(|rec| (*t, rec)))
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
            self.memberships.remove(&(t, user_id));
            self.overridden.remove(&(t, user_id));
            // Revoke live sessions for removed tenants so re-adding the
            // user cannot resurrect previously orphaned tokens.
            for rec in self
                .sessions
                .values_mut()
                .filter(|r| r.user_id == user_id && r.tenant_id == t && r.revoked_at.is_none())
            {
                rec.revoked_at = Some(now);
            }
            // Drop unredeemed approvals for the removed tenant too: the
            // approver lost access, so a later poll must not mint a session.
            self.device_codes.retain(|_, d| {
                d.user_id != Some(user_id) || d.tenant_id != Some(t) || d.consumed_at.is_some()
            });
        }

        for group in groups {
            let slug = format!("{provider}-org-{}", group.external_group_id);
            let existing_group = self
                .tenants
                .iter()
                .find(|(_, t)| {
                    t.source_provider.as_deref() == Some(provider)
                        && t.source_group_id.as_deref() == Some(group.external_group_id.as_str())
                })
                .map(|(id, _)| *id);
            if let Some(id) = existing_group
                && let Some(rec) = self.tenants.get_mut(&id)
            {
                rec.display_name.clone_from(&group.name);
            }
            let tenant_id = if let Some(id) = existing_group {
                id
            } else {
                let id = Uuid::new_v4();
                self.tenants.insert(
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
            if !self.granted.contains(&key)
                && !self.overridden.contains(&key)
                && !self.removed.contains(&key)
            {
                self.memberships.insert((tenant_id, user_id), group.role);
            }
        }

        let memberships = self.memberships_of(user_id);
        let after: HashMap<Uuid, TenantRole> =
            memberships.iter().map(|m| (m.tenant_id, m.role)).collect();
        for (tenant_id, event, role) in crate::identity::membership_audit_diff(&before, &after) {
            push_audit(self, tenant_id, Some(user_id), user_id, event, role, now);
        }
        SyncOutcome {
            user_id,
            personal_tenant_id,
            memberships,
        }
    }

    pub(super) fn grant_tenant_access(
        &mut self,
        tenant_ref: &str,
        provider: &str,
        subject: &str,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<Uuid, IdentityStoreError> {
        let tenant_id = self
            .tenants
            .iter()
            .find(|(id, t)| t.slug == tenant_ref || id.to_string() == tenant_ref)
            .map(|(id, _)| *id)
            .ok_or_else(|| IdentityStoreError::TenantNotFound(tenant_ref.to_owned()))?;
        let key = (provider.to_owned(), subject.to_owned());
        let user_id = *self.identities.entry(key).or_insert_with(Uuid::new_v4);
        self.logins.entry(user_id).or_default();
        self.memberships.insert((tenant_id, user_id), role);
        self.granted.insert((tenant_id, user_id));
        self.overridden.remove(&(tenant_id, user_id));
        self.removed.remove(&(tenant_id, user_id));
        push_audit(
            self,
            tenant_id,
            None,
            user_id,
            "membership_granted",
            Some(role),
            now,
        );
        Ok(user_id)
    }

    pub(super) fn revoke_user_sessions(
        &mut self,
        actor: &AuthContext,
        target_user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<u64, IdentityStoreError> {
        if !self
            .memberships
            .get(&(actor.tenant_id, actor.user_id))
            .is_some_and(TenantRole::is_admin)
        {
            return Err(IdentityStoreError::Forbidden {
                reason: "revoking sessions requires tenant admin role".to_owned(),
            });
        }
        let count = self.revoke_tenant_access(actor.tenant_id, target_user_id, now);
        if count > 0 {
            push_audit(
                self,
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

    pub(super) fn list_membership_audit(
        &self,
        actor: &AuthContext,
        limit: u32,
        after: Option<MembershipAuditCursor>,
    ) -> Vec<MembershipAuditEvent> {
        let mut out: Vec<MembershipAuditEvent> = self
            .audit
            .iter()
            .filter(|e| e.tenant_id == actor.tenant_id)
            .filter(|e| after.is_none_or(|c| (e.created_at, e.id) < (c.created_at, c.id)))
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        out.truncate(usize::try_from(limit.clamp(1, 201)).unwrap_or(201));
        out
    }
}
