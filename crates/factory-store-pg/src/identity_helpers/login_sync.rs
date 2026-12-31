//! Login synchronization and stale group membership pruning.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::identity::{
    ExternalIdentity, GroupSync, SyncOutcome, TenantMembershipInfo, TenantRole,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    MEMBERSHIP_ORDER, MembershipRow, MembershipSource, ensure_identity, ensure_tenant,
    insert_membership_audit, parse_role, upsert_membership,
};
use crate::db::map_sqlx_err;

/// Revokes live sessions on group tenants the user is leaving, then
/// deletes those stale memberships. Sessions are revoked first so
/// re-adding the user cannot resurrect previously orphaned tokens.
/// Operator grants, and the sessions relying on them, are kept.
async fn revoke_and_prune_stale_group_memberships(
    tx: &mut Transaction<'_, Postgres>,
    provider: &str,
    user_id: Uuid,
    wanted: &[&str],
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    sqlx::query(
        "UPDATE sessions SET revoked_at = $4 \
             WHERE user_id = $1 AND revoked_at IS NULL AND tenant_id IN ( \
                 SELECT id FROM tenants \
                 WHERE kind = 'group' AND source_provider = $2 \
                   AND NOT (source_external_group_id = ANY($3::text[])) \
             ) AND NOT EXISTS ( \
                 SELECT 1 FROM tenant_memberships m \
                 WHERE m.tenant_id = sessions.tenant_id AND m.user_id = $1 \
                   AND m.source = 'grant' \
             )",
    )
    .bind(user_id)
    .bind(provider)
    .bind(wanted)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    // Drop unredeemed approvals for the tenants being left too: the
    // approver lost access, so a later poll must not mint a session.
    sqlx::query(
        "DELETE FROM oauth_device_codes \
             WHERE user_id = $1 AND consumed_at IS NULL AND tenant_id IN ( \
                 SELECT id FROM tenants \
                 WHERE kind = 'group' AND source_provider = $2 \
                   AND NOT (source_external_group_id = ANY($3::text[])) \
             )",
    )
    .bind(user_id)
    .bind(provider)
    .bind(wanted)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    sqlx::query(
        "DELETE FROM tenant_memberships \
             WHERE user_id = $1 AND source <> 'grant' AND tenant_id IN ( \
                 SELECT id FROM tenants \
                 WHERE kind = 'group' AND source_provider = $2 \
                   AND NOT (source_external_group_id = ANY($3::text[])) \
             )",
    )
    .bind(user_id)
    .bind(provider)
    .bind(wanted)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

/// Upserts the user, personal tenant and group memberships for a login and
/// records the membership changes. Caller holds a transaction.
pub(crate) async fn sync_login_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    provider: &str,
    identity: &ExternalIdentity,
    groups: &[GroupSync],
    now: DateTime<Utc>,
) -> Result<SyncOutcome, SharedStoreError> {
    let user_id =
        ensure_identity(tx, provider, &identity.subject, Some(&identity.login), now).await?;

    // Pre-sync snapshot for the membership audit diff (below).
    let before_rows: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT tenant_id, role, source <> 'provider' FROM tenant_memberships WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let mut before: HashMap<Uuid, TenantRole> = HashMap::new();
    // Tenants whose membership sync must not write: an administrator set the
    // role, or removed the user. Stays accurate for the whole transaction:
    // both take the identity lock that `ensure_identity` acquired above.
    let mut pinned: HashSet<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM tenant_membership_removals WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
            .into_iter()
            .collect();
    for (tenant_id, raw, is_pinned) in before_rows {
        before.insert(tenant_id, parse_role(&raw)?);
        if is_pinned {
            pinned.insert(tenant_id);
        }
    }

    // Personal tenant (owner membership).
    let personal_slug = format!("{provider}-user-{}", identity.subject);
    let personal_tenant_id =
        ensure_tenant(tx, &personal_slug, &identity.login, "personal", None, None).await?;
    upsert_membership(
        tx,
        personal_tenant_id,
        user_id,
        TenantRole::Owner,
        MembershipSource::Provider,
        now,
    )
    .await?;

    // Remove stale group memberships for this provider (tenant rows stay).
    let wanted: Vec<&str> = groups
        .iter()
        .map(|g| g.external_group_id.as_str())
        .collect();
    revoke_and_prune_stale_group_memberships(tx, provider, user_id, &wanted, now).await?;

    for group in groups {
        let slug = format!("{provider}-org-{}", group.external_group_id);
        let tenant_id = ensure_tenant(
            tx,
            &slug,
            &group.name,
            "group",
            Some(provider),
            Some(&group.external_group_id),
        )
        .await?;
        if !pinned.contains(&tenant_id) {
            upsert_membership(
                tx,
                tenant_id,
                user_id,
                group.role,
                MembershipSource::Provider,
                now,
            )
            .await?;
        }
    }

    let rows = sqlx::query_as::<_, MembershipRow>(&format!(
        "SELECT m.tenant_id, t.slug, t.display_name, t.kind, m.role \
             FROM tenant_memberships m JOIN tenants t ON t.id = m.tenant_id \
             WHERE m.user_id = $1 {MEMBERSHIP_ORDER}"
    ))
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let memberships: Vec<TenantMembershipInfo> = rows
        .into_iter()
        .map(TenantMembershipInfo::try_from)
        .collect::<Result<_, _>>()?;

    let after: HashMap<Uuid, TenantRole> =
        memberships.iter().map(|m| (m.tenant_id, m.role)).collect();
    for (tenant_id, event, role) in factory_core::identity::membership_audit_diff(&before, &after) {
        insert_membership_audit(tx, tenant_id, Some(user_id), user_id, event, role, now).await?;
    }

    Ok(SyncOutcome {
        user_id,
        personal_tenant_id,
        memberships,
    })
}
