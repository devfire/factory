use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{
    AuthContext, ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, ExternalIdentity, GroupSync,
    IdentityStore, MembershipAuditCursor, MembershipAuditEvent, NewAuthRequest, NewDeviceCode,
    NewSession, ResolvedSession, SyncOutcome, TenantMembershipInfo, TenantRole,
};
use factory_core::ids::Sha256Hex;
use secrecy::{ExposeSecret, SecretString};
use sqlx::FromRow;
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, purge_expired_rows};

use crate::identity_helpers::{
    DeviceCodeRow, MEMBERSHIP_ORDER, MembershipRow, MembershipSource, ResolvedRow, backend,
    ensure_identity, insert_membership_audit, insert_session, lock_user, parse_kind, parse_role,
    revoke_all_user_access, revoke_tenant_access, sync_login_in_tx, upsert_membership,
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
        sqlx::query(
            "INSERT INTO oauth_auth_requests (state_sha256, code_verifier, next, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(request.state_sha256.as_str())
        .bind(request.code_verifier.expose_secret())
        .bind(&request.next)
        .bind(request.expires_at)
        .bind(request.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn consume_auth_request(
        &self,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedAuthRequest>, IdentityStoreError> {
        #[derive(FromRow)]
        struct ConsumedRow {
            code_verifier: String,
            next: String,
        }
        let row = sqlx::query_as::<_, ConsumedRow>(
            "DELETE FROM oauth_auth_requests \
             WHERE state_sha256 = $1 AND expires_at > $2 \
             RETURNING code_verifier, next",
        )
        .bind(state_sha256.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.map(|r| ConsumedAuthRequest {
            code_verifier: SecretString::from(r.code_verifier),
            next: r.next,
        }))
    }

    async fn create_device_code(&self, code: &NewDeviceCode) -> Result<(), IdentityStoreError> {
        sqlx::query(
            "INSERT INTO oauth_device_codes \
                 (device_code_sha256, user_code, interval_secs, next_poll_at, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(code.device_code_sha256.as_str())
        .bind(&code.user_code)
        .bind(i32::try_from(code.interval_secs).map_err(|_| backend("interval_secs out of range"))?)
        .bind(code.next_poll_at)
        .bind(code.expires_at)
        .bind(code.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeInfo>, IdentityStoreError> {
        let row = sqlx::query_as::<_, DeviceCodeRow>(
            "SELECT user_code, expires_at, interval_secs, next_poll_at, \
                    authorized_at, consumed_at, user_id, tenant_id, \
                    approver_session_expires_at \
             FROM oauth_device_codes WHERE user_code = $1",
        )
        .bind(user_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.map(|r| DeviceCodeInfo {
            user_code: r.user_code,
            expires_at: r.expires_at,
            authorized_at: r.authorized_at,
            consumed_at: r.consumed_at,
            user_id: r.user_id,
            tenant_id: r.tenant_id,
            approver_session_expires_at: r.approver_session_expires_at,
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
        let res = sqlx::query(
            "UPDATE oauth_device_codes \
             SET authorized_at = $2, user_id = $3, tenant_id = $4, \
                 approver_session_expires_at = $5 \
             WHERE user_code = $1 AND consumed_at IS NULL \
               AND expires_at > $2 AND authorized_at IS NULL",
        )
        .bind(user_code)
        .bind(now)
        .bind(user_id)
        .bind(tenant_id)
        .bind(approver_session_expires_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn poll_device_code(
        &self,
        device_code_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<DevicePoll, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row = sqlx::query_as::<_, DeviceCodeRow>(
            "SELECT user_code, expires_at, interval_secs, next_poll_at, \
                    authorized_at, consumed_at, user_id, tenant_id, \
                    approver_session_expires_at \
             FROM oauth_device_codes WHERE device_code_sha256 = $1 FOR UPDATE",
        )
        .bind(device_code_sha256.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(row) = row else {
            return Ok(DevicePoll::Unknown);
        };
        // Consumed is checked before expiry: a consumed code stays consumed.
        if row.consumed_at.is_some() {
            return Ok(DevicePoll::Consumed);
        }
        if row.expires_at <= now {
            return Ok(DevicePoll::Expired);
        }
        if row.authorized_at.is_some() {
            // user_id/tenant_id are SET NULL on user/tenant delete, and
            // callers pass Uuid::nil() placeholders in new_session: never
            // fall back to them (FK violation / 500). Reject cleanly and
            // verify the approved pair still holds a membership.
            let (Some(uid), Some(tid)) = (row.user_id, row.tenant_id) else {
                return Ok(DevicePoll::Denied);
            };
            // The approval is only as fresh as the session that signed it.
            if let Some(cap) = row.approver_session_expires_at
                && cap <= now
            {
                return Ok(DevicePoll::Denied);
            }
            let is_member: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM tenant_memberships m \
                 WHERE m.tenant_id = $1 AND m.user_id = $2 \
                   AND NOT EXISTS(SELECT 1 FROM local_credentials c \
                       WHERE c.user_id = m.user_id AND c.disabled_at IS NOT NULL))",
            )
            .bind(tid)
            .bind(uid)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            if !is_member {
                return Ok(DevicePoll::Denied);
            }
            let mut session = new_session.clone();
            session.user_id = uid;
            session.tenant_id = tid;
            if let Some(cap) = row.approver_session_expires_at {
                session.expires_at = session.expires_at.min(cap);
            }
            let expires_at = session.expires_at;
            insert_session(&mut tx, &session).await?;
            sqlx::query(
                "UPDATE oauth_device_codes SET consumed_at = $2 WHERE device_code_sha256 = $1",
            )
            .bind(device_code_sha256.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(DevicePoll::Authorized { expires_at });
        }
        if now < row.next_poll_at {
            let interval_secs = i64::from((row.interval_secs * 2).min(60));
            let next_poll_at = now + Duration::seconds(interval_secs);
            sqlx::query(
                "UPDATE oauth_device_codes SET interval_secs = $2, next_poll_at = $3 \
                 WHERE device_code_sha256 = $1",
            )
            .bind(device_code_sha256.as_str())
            .bind(i32::try_from(interval_secs).map_err(|_| backend("interval_secs out of range"))?)
            .bind(next_poll_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(DevicePoll::SlowDown { interval_secs });
        }
        let next_poll_at = now + Duration::seconds(i64::from(row.interval_secs));
        sqlx::query(
            "UPDATE oauth_device_codes SET next_poll_at = $2 WHERE device_code_sha256 = $1",
        )
        .bind(device_code_sha256.as_str())
        .bind(next_poll_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(DevicePoll::Pending)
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let outcome = sync_login_in_tx(
            &mut tx,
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
        sqlx::query(
            "INSERT INTO local_credentials (user_id, username, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $4) \
             ON CONFLICT (username) DO UPDATE SET user_id = EXCLUDED.user_id, \
                 password_hash = EXCLUDED.password_hash, updated_at = EXCLUDED.updated_at, \
                 disabled_at = NULL",
        )
        .bind(outcome.user_id)
        .bind(username)
        .bind(password_hash)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        revoke_all_user_access(&mut tx, outcome.user_id, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(outcome)
    }

    async fn local_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, IdentityStoreError> {
        sqlx::query_scalar(
            "SELECT password_hash FROM local_credentials \
             WHERE username = $1 AND disabled_at IS NULL",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| IdentityStoreError::from(map_sqlx_err(e)))
    }

    async fn insert_local_user_if_absent(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Fast path check inside the transaction; the INSERT below is the
        // race arbiter (ON CONFLICT DO NOTHING), so two first-start replicas
        // cannot both insert. sync_login is idempotent for the same subject,
        // so the losing replica's user/tenant creation is harmless.
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM local_credentials WHERE username = $1)",
        )
        .bind(username)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if exists {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(false);
        }
        let outcome = sync_login_in_tx(
            &mut tx,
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
        let inserted = sqlx::query(
            "INSERT INTO local_credentials (user_id, username, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $4) ON CONFLICT (username) DO NOTHING",
        )
        .bind(outcome.user_id)
        .bind(username)
        .bind(password_hash)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .rows_affected();
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(inserted > 0)
    }

    async fn has_local_user(&self) -> Result<bool, IdentityStoreError> {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM local_credentials)")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| IdentityStoreError::from(map_sqlx_err(e)))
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
