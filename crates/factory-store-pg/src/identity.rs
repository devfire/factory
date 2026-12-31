mod local_credentials;
mod oauth;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{
    AuthContext, ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, ExternalIdentity, GroupSync,
    IdentityStore, MembershipAuditCursor, MembershipAuditEvent, NewAuthRequest, NewDeviceCode,
    NewSession, ResolvedSession, SyncOutcome, TenantMembershipInfo, TenantRole,
};
use factory_core::ids::Sha256Hex;
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, purge_expired_rows};
use crate::identity_helpers::{
    MEMBERSHIP_ORDER, MembershipRow, MembershipSource, ResolvedRow, ensure_identity,
    insert_membership_audit, insert_session, lock_user, parse_kind, parse_role,
    revoke_tenant_access, sync_login_in_tx, upsert_membership,
};

#[async_trait]
impl IdentityStore for PgStore {
    async fn sync_login(
        &self,
        provider: &str,
        identity: &ExternalIdentity,
        groups: &[GroupSync],
        now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let outcome = sync_login_in_tx(&mut tx, provider, identity, groups, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(outcome)
    }

    async fn resolve_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ResolvedSession>, IdentityStoreError> {
        let row = sqlx::query_as::<_, ResolvedRow>(
            "SELECT s.user_id, s.tenant_id, t.slug AS tenant_slug, m.role, s.kind, s.expires_at, \
                    COALESCE((SELECT i.external_login FROM identities i \
                              WHERE i.user_id = s.user_id \
                              ORDER BY i.provider ASC LIMIT 1), '') AS login \
             FROM sessions s \
             JOIN tenant_memberships m ON m.tenant_id = s.tenant_id AND m.user_id = s.user_id \
             JOIN tenants t ON t.id = s.tenant_id \
             WHERE s.token_sha256 = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 \
               AND NOT EXISTS(SELECT 1 FROM local_credentials c \
                   WHERE c.user_id = s.user_id AND c.disabled_at IS NOT NULL)",
        )
        .bind(token_sha256.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(ResolvedSession {
            user_id: row.user_id,
            tenant_id: row.tenant_id,
            tenant_slug: row.tenant_slug,
            role: parse_role(&row.role)?,
            login: row.login,
            kind: parse_kind(&row.kind)?,
            expires_at: row.expires_at,
        }))
    }

    async fn create_session(&self, session: &NewSession) -> Result<(), IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        insert_session(&mut tx, session).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn revoke_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError> {
        sqlx::query("UPDATE sessions SET revoked_at = $2 WHERE token_sha256 = $1")
            .bind(token_sha256.as_str())
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn rotate_session(
        &self,
        old_token_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Serialize with a concurrent revoke of this user's sessions: a
        // rotation must not insert a session the revoke already passed.
        lock_user(&mut tx, new_session.user_id).await?;
        // A password reset updates this row before revoking sessions; waiting
        // for it keeps the rotated session from outliving the reset.
        sqlx::query("SELECT 1 FROM local_credentials WHERE user_id = $1 FOR SHARE")
            .bind(new_session.user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let old: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
            "SELECT user_id, expires_at FROM sessions \
             WHERE token_sha256 = $1 AND revoked_at IS NULL AND expires_at > $2 \
             FOR UPDATE",
        )
        .bind(old_token_sha256.as_str())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some((old_user_id, old_expires_at)) = old else {
            return Err(IdentityStoreError::Forbidden {
                reason: "session not found".to_owned(),
            });
        };
        if old_user_id != new_session.user_id {
            return Err(IdentityStoreError::Forbidden {
                reason: "not a tenant member".to_owned(),
            });
        }
        let is_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tenant_memberships \
             WHERE tenant_id = $1 AND user_id = $2)",
        )
        .bind(new_session.tenant_id)
        .bind(new_session.user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !is_member {
            return Err(IdentityStoreError::Forbidden {
                reason: "not a tenant member".to_owned(),
            });
        }
        sqlx::query("UPDATE sessions SET revoked_at = $2 WHERE token_sha256 = $1")
            .bind(old_token_sha256.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let mut capped = new_session.clone();
        capped.expires_at = capped.expires_at.min(old_expires_at);
        insert_session(&mut tx, &capped).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn create_auth_request(
        &self,
        request: &NewAuthRequest,
    ) -> Result<(), IdentityStoreError> {
        self.create_auth_request_inner(request).await
    }

    async fn consume_auth_request(
        &self,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedAuthRequest>, IdentityStoreError> {
        self.consume_auth_request_inner(state_sha256, now).await
    }

    async fn create_device_code(&self, code: &NewDeviceCode) -> Result<(), IdentityStoreError> {
        self.create_device_code_inner(code).await
    }

    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeInfo>, IdentityStoreError> {
        self.get_device_code_by_user_code_inner(user_code).await
    }

    async fn authorize_device_code(
        &self,
        user_code: &str,
        user_id: Uuid,
        tenant_id: Uuid,
        approver_session_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError> {
        self.authorize_device_code_inner(
            user_code,
            user_id,
            tenant_id,
            approver_session_expires_at,
            now,
        )
        .await
    }

    async fn poll_device_code(
        &self,
        device_code_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<DevicePoll, IdentityStoreError> {
        self.poll_device_code_inner(device_code_sha256, new_session, now)
            .await
    }

    async fn list_user_tenants(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembershipInfo>, IdentityStoreError> {
        let rows = sqlx::query_as::<_, MembershipRow>(&format!(
            "SELECT m.tenant_id, t.slug, t.display_name, t.kind, m.role \
                 FROM tenant_memberships m JOIN tenants t ON t.id = m.tenant_id \
                 WHERE m.user_id = $1 {MEMBERSHIP_ORDER}"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| TenantMembershipInfo::try_from(row).map_err(Into::into))
            .collect()
    }

    async fn grant_tenant_access(
        &self,
        tenant_ref: &str,
        provider: &str,
        subject: &str,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<Uuid, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let tenant_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM tenants WHERE slug = $1 OR id::text = $1 ORDER BY slug ASC LIMIT 1",
        )
        .bind(tenant_ref)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(tenant_id) = tenant_id else {
            return Err(IdentityStoreError::TenantNotFound(tenant_ref.to_owned()));
        };
        // Keep the existing user for this identity if there is one; only a
        // first-ever grant creates a user (login snapshot stays NULL).
        let user_id = ensure_identity(&mut tx, provider, subject, None, now).await?;
        sqlx::query("DELETE FROM tenant_membership_removals WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        upsert_membership(
            &mut tx,
            tenant_id,
            user_id,
            role,
            MembershipSource::Grant,
            now,
        )
        .await?;
        insert_membership_audit(
            &mut tx,
            tenant_id,
            None,
            user_id,
            "membership_granted",
            Some(role),
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Serialize with a concurrent rotation of this user's sessions (see
        // `rotate_session`) so the UPDATE below cannot miss a fresh one.
        lock_user(&mut tx, target_user_id).await?;
        // Re-check admin against current membership, not the session snapshot.
        let actor_role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM tenant_memberships WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(actor.tenant_id)
        .bind(actor.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !actor_role
            .as_deref()
            .and_then(TenantRole::parse)
            .is_some_and(|r| r.is_admin())
        {
            return Err(IdentityStoreError::Forbidden {
                reason: "revoking sessions requires tenant admin role".to_owned(),
            });
        }
        let count = revoke_tenant_access(&mut tx, actor.tenant_id, target_user_id, now).await?;
        if count > 0 {
            insert_membership_audit(
                &mut tx,
                actor.tenant_id,
                Some(actor.user_id),
                target_user_id,
                "sessions_revoked",
                None,
                now,
            )
            .await?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(count)
    }

    async fn list_membership_audit(
        &self,
        actor: &AuthContext,
        limit: u32,
        after: Option<MembershipAuditCursor>,
    ) -> Result<Vec<MembershipAuditEvent>, IdentityStoreError> {
        type AuditRow = (
            i64,
            Uuid,
            Option<Uuid>,
            Uuid,
            String,
            Option<String>,
            DateTime<Utc>,
        );
        actor.require_admin("listing membership audit")?;
        let (after_at, after_id) = after.map_or((None, None), |c| (Some(c.created_at), Some(c.id)));
        let rows = sqlx::query_as::<_, AuditRow>("SELECT id, tenant_id, actor_user_id, target_user_id, event_type, role, created_at FROM tenant_membership_audit_events WHERE tenant_id = $1 AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3)) ORDER BY created_at DESC, id DESC LIMIT $4").bind(actor.tenant_id).bind(after_at).bind(after_id).bind(i64::from(limit.clamp(1, 201))).fetch_all(&self.pool).await.map_err(map_sqlx_err)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, tenant_id, actor_user_id, target_user_id, event_type, role, created_at)| {
                    MembershipAuditEvent {
                        id,
                        tenant_id,
                        actor_user_id,
                        target_user_id,
                        event_type,
                        role: role.as_deref().and_then(TenantRole::parse),
                        created_at,
                    }
                },
            )
            .collect())
    }

    async fn upsert_local_user(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError> {
        self.upsert_local_user_inner(username, password_hash, now)
            .await
    }

    async fn local_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, IdentityStoreError> {
        self.local_password_hash_inner(username).await
    }

    async fn insert_local_user_if_absent(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError> {
        self.insert_local_user_if_absent_inner(username, password_hash, now)
            .await
    }

    async fn has_local_user(&self) -> Result<bool, IdentityStoreError> {
        self.has_local_user_inner().await
    }

    async fn purge_identity_transients(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, IdentityStoreError> {
        self.purge_identity_transients_inner(now, limit)
            .await
            .map_err(Into::into)
    }
}

impl PgStore {
    pub(crate) async fn purge_identity_transients_inner(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, factory_core::error::SharedStoreError> {
        let sessions =
            purge_expired_rows(&self.pool, "sessions", "token_sha256", now, limit).await?;
        purge_expired_rows(
            &self.pool,
            "oauth_auth_requests",
            "state_sha256",
            now,
            limit,
        )
        .await?;
        purge_expired_rows(
            &self.pool,
            "oauth_device_codes",
            "device_code_sha256",
            now,
            limit,
        )
        .await?;
        Ok(sessions)
    }
}
