//! OAuth authorization requests and device code flow on PostgreSQL.

use chrono::{DateTime, Duration, Utc};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{
    ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, NewAuthRequest, NewDeviceCode, NewSession,
};
use factory_core::ids::Sha256Hex;
use secrecy::{ExposeSecret, SecretString};
use sqlx::FromRow;
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::identity_helpers::{DeviceCodeRow, backend, insert_session};

impl PgStore {
    pub(super) async fn create_auth_request_inner(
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

    pub(super) async fn consume_auth_request_inner(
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

    pub(super) async fn create_device_code_inner(
        &self,
        code: &NewDeviceCode,
    ) -> Result<(), IdentityStoreError> {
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

    pub(super) async fn get_device_code_by_user_code_inner(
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

    pub(super) async fn authorize_device_code_inner(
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

    pub(super) async fn poll_device_code_inner(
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
}
