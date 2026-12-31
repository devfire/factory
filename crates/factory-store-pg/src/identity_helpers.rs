//! Shared row types and transactional helpers for the identity store.

mod login_sync;

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::identity::{NewSession, SessionKind, TenantMembershipInfo, TenantRole};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

pub(crate) use self::login_sync::sync_login_in_tx;
use crate::db::map_sqlx_err;

pub(crate) fn backend(message: impl Into<String>) -> SharedStoreError {
    SharedStoreError::Backend {
        message: message.into(),
        source: None,
    }
}

pub(crate) fn parse_role(raw: &str) -> Result<TenantRole, SharedStoreError> {
    TenantRole::parse(raw).ok_or_else(|| backend(format!("unknown tenant role: {raw}")))
}

pub(crate) fn parse_kind(raw: &str) -> Result<SessionKind, SharedStoreError> {
    SessionKind::parse(raw).ok_or_else(|| backend(format!("unknown session kind: {raw}")))
}

/// SQL predicate, over a `tenant_memberships` row aliased `m`, for "this
/// user can sign in": a non-local identity, or an enabled local
/// credential. Members who cannot sign in (disabled, or a local identity
/// with no credential yet) must not count as someone else who could act.
pub(crate) const CAN_SIGN_IN: &str = "(EXISTS(SELECT 1 FROM identities i \
    WHERE i.user_id = m.user_id AND i.provider <> 'local') \
    OR EXISTS(SELECT 1 FROM local_credentials c \
    WHERE c.user_id = m.user_id AND c.disabled_at IS NULL))";

#[derive(FromRow)]
pub(crate) struct ResolvedRow {
    pub(crate) user_id: Uuid,
    pub(crate) tenant_id: Uuid,
    pub(crate) tenant_slug: String,
    pub(crate) role: String,
    pub(crate) login: String,
    pub(crate) kind: String,
    pub(crate) expires_at: DateTime<Utc>,
}

#[derive(FromRow)]
pub(crate) struct MembershipRow {
    pub(crate) tenant_id: Uuid,
    pub(crate) slug: String,
    pub(crate) display_name: String,
    pub(crate) kind: String,
    pub(crate) role: String,
}

impl TryFrom<MembershipRow> for TenantMembershipInfo {
    type Error = SharedStoreError;

    fn try_from(row: MembershipRow) -> Result<Self, Self::Error> {
        let role = TenantRole::parse(&row.role).ok_or_else(|| SharedStoreError::Decode {
            entity: "tenant_membership",
            message: format!("unknown tenant role `{}`", row.role),
            source: None,
        })?;
        Ok(Self {
            tenant_id: row.tenant_id,
            slug: row.slug,
            display_name: row.display_name,
            kind: row.kind,
            role,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct DeviceCodeRow {
    pub(crate) user_code: String,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) interval_secs: i32,
    pub(crate) next_poll_at: DateTime<Utc>,
    pub(crate) authorized_at: Option<DateTime<Utc>>,
    pub(crate) consumed_at: Option<DateTime<Utc>>,
    pub(crate) user_id: Option<Uuid>,
    pub(crate) tenant_id: Option<Uuid>,
    pub(crate) approver_session_expires_at: Option<DateTime<Utc>>,
}

/// Serializes changes to one identity until the transaction ends.
pub(crate) async fn lock_identity(
    tx: &mut Transaction<'_, Postgres>,
    provider: &str,
    subject: &str,
) -> Result<(), SharedStoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("{provider}\u{1f}{subject}"))
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    Ok(())
}

/// Serializes session rotation and revocation for one user until the
/// transaction ends: a rotation must not slip a fresh session past a
/// concurrent revoke of the same user.
pub(crate) async fn lock_user(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<(), SharedStoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("user\u{1f}{user_id}"))
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    Ok(())
}

/// Finds or creates the user for (`provider`, `subject`), updating the
/// login snapshot when `login` is `Some`. Caller holds a transaction.
pub(crate) async fn ensure_identity(
    tx: &mut Transaction<'_, Postgres>,
    provider: &str,
    subject: &str,
    login: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Uuid, SharedStoreError> {
    // Serialize concurrent first logins for the same identity on an
    // advisory lock so the SELECT-then-INSERT below cannot race into a
    // 23505 on identities PK (provider, external_subject).
    lock_identity(tx, provider, subject).await?;
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM identities WHERE provider = $1 AND external_subject = $2",
    )
    .bind(provider)
    .bind(subject)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    if let Some(user_id) = existing {
        if let Some(login) = login {
            sqlx::query(
                "UPDATE identities SET external_login = $3 \
                 WHERE provider = $1 AND external_subject = $2",
            )
            .bind(provider)
            .bind(subject)
            .bind(login)
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        return Ok(user_id);
    }
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, $2)")
        .bind(user_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO identities (provider, external_subject, user_id, external_login) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (provider, external_subject) DO NOTHING RETURNING user_id",
    )
    .bind(provider)
    .bind(subject)
    .bind(user_id)
    .bind(login)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    if inserted.is_some() {
        return Ok(user_id);
    }
    // Lost the race despite the advisory lock (e.g. a writer not taking
    // it): adopt the winner's user and apply the login snapshot.
    let winner: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM identities WHERE provider = $1 AND external_subject = $2",
    )
    .bind(provider)
    .bind(subject)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or_else(|| backend("identity insert conflicted but row missing"))?;
    if let Some(login) = login {
        sqlx::query(
            "UPDATE identities SET external_login = $3 \
             WHERE provider = $1 AND external_subject = $2",
        )
        .bind(provider)
        .bind(subject)
        .bind(login)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    }
    Ok(winner)
}

/// Creates the tenant for `slug` if absent and returns its id.
pub(crate) async fn ensure_tenant(
    tx: &mut Transaction<'_, Postgres>,
    slug: &str,
    display_name: &str,
    kind: &str,
    source_provider: Option<&str>,
    source_external_group_id: Option<&str>,
) -> Result<Uuid, SharedStoreError> {
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO tenants (id, slug, display_name, kind, source_provider, source_external_group_id) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (slug) DO UPDATE SET display_name = EXCLUDED.display_name \
             WHERE tenants.display_name IS DISTINCT FROM EXCLUDED.display_name \
             RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(slug)
    .bind(display_name)
    .bind(kind)
    .bind(source_provider)
    .bind(source_external_group_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    if let Some(id) = inserted {
        return Ok(id);
    }
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM tenants WHERE slug = $1")
        .bind(slug)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| backend("tenant insert conflicted but row missing"))
}

/// Who set a membership (`tenant_memberships.source`).
#[derive(Clone, Copy)]
pub(crate) enum MembershipSource {
    /// Login sync; kept in step with the identity provider.
    Provider,
    /// Operator or administrator grant; login sync leaves it alone in group
    /// tenants.
    Grant,
    /// Role pinned by an administrator; removed once the provider drops it.
    Override,
}

impl MembershipSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Grant => "grant",
            Self::Override => "override",
        }
    }
}

pub(crate) async fn upsert_membership(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    user_id: Uuid,
    role: TenantRole,
    source: MembershipSource,
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, source, synced_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, user_id) \
         DO UPDATE SET role = EXCLUDED.role, source = EXCLUDED.source, \
                       synced_at = EXCLUDED.synced_at",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(role.as_str())
    .bind(source.as_str())
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

/// Appends one membership audit row. Caller holds a transaction.
pub(crate) async fn insert_membership_audit(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    actor_user_id: Option<Uuid>,
    target_user_id: Uuid,
    event_type: &str,
    role: Option<TenantRole>,
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    sqlx::query("INSERT INTO tenant_membership_audit_events (tenant_id, actor_user_id, target_user_id, event_type, role, created_at) VALUES ($1, $2, $3, $4, $5, $6)").bind(tenant_id).bind(actor_user_id).bind(target_user_id).bind(event_type).bind(role.map(|r| r.as_str())).bind(now).execute(&mut **tx).await.map_err(map_sqlx_err)?;
    Ok(())
}

pub(crate) async fn insert_session(
    tx: &mut Transaction<'_, Postgres>,
    session: &NewSession,
) -> Result<(), SharedStoreError> {
    sqlx::query(
        "INSERT INTO sessions (token_sha256, user_id, tenant_id, kind, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(session.token_sha256.as_str())
    .bind(session.user_id)
    .bind(session.tenant_id)
    .bind(session.kind.as_str())
    .bind(session.expires_at)
    .bind(session.created_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

pub(crate) const MEMBERSHIP_ORDER: &str =
    "ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, slug ASC";

/// Ends a user's access in one tenant: unconsumed device approvals first
/// (matching `revoke_all_user_access` so a concurrent poll cannot slip a new
/// session past the update), then live sessions. Returns revoked session count.
pub(crate) async fn revoke_tenant_access(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<u64, SharedStoreError> {
    sqlx::query(
        "DELETE FROM oauth_device_codes \
         WHERE user_id = $1 AND tenant_id = $2 AND consumed_at IS NULL",
    )
    .bind(user_id)
    .bind(tenant_id)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND tenant_id = $2 \
         AND revoked_at IS NULL AND expires_at > $3",
    )
    .bind(user_id)
    .bind(tenant_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(res.rows_affected())
}

/// Ends all access obtained with a user's previous credential: live
/// sessions in every tenant and approved device codes that have not been
/// redeemed yet. Device codes go first: that waits for a poll already
/// redeeming one, so the session it creates is revoked too.
pub(crate) async fn revoke_all_user_access(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    sqlx::query("DELETE FROM oauth_device_codes WHERE user_id = $1 AND consumed_at IS NULL")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    sqlx::query("UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(user_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_membership_role_returns_decode_error() {
        let row = MembershipRow {
            tenant_id: Uuid::nil(),
            slug: "acme".to_owned(),
            display_name: "Acme".to_owned(),
            kind: "group".to_owned(),
            role: "bogus".to_owned(),
        };
        let err = TenantMembershipInfo::try_from(row).unwrap_err();
        assert!(matches!(
            err,
            SharedStoreError::Decode {
                entity: "tenant_membership",
                ..
            }
        ));
    }
}
