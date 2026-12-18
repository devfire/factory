use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::Sha256Hex;
use factory_core::ports::{NewUiSession, SessionStore, UiSession};
use sqlx::FromRow;

use crate::PgStore;
use crate::db::{map_row_decode_err, map_sqlx_err};

#[derive(FromRow)]
struct UiSessionRow {
    principal: String,
    api_key_sha256: String,
    expires_at: DateTime<Utc>,
}

impl PgStore {
    pub(crate) async fn purge_expired_sessions_impl(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, StoreError> {
        let clamped = limit.clamp(1, 500);
        let res = sqlx::query(
            "DELETE FROM ui_sessions \
             WHERE token_sha256 IN ( \
                 SELECT token_sha256 FROM ui_sessions \
                 WHERE expires_at <= $1 \
                 ORDER BY expires_at ASC \
                 LIMIT $2 \
             )",
        )
        .bind(now)
        .bind(clamped)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }
}

#[async_trait]
impl SessionStore for PgStore {
    async fn create_session(&self, session: &NewUiSession) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO ui_sessions (token_sha256, principal, api_key_sha256, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(session.token_sha256.as_str())
        .bind(&session.principal)
        .bind(session.api_key_sha256.as_str())
        .bind(session.expires_at)
        .bind(session.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn resolve_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<UiSession>, StoreError> {
        let row = sqlx::query(
            "SELECT principal, api_key_sha256, expires_at \
             FROM ui_sessions \
             WHERE token_sha256 = $1 AND expires_at > $2",
        )
        .bind(token_sha256.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let decoded = UiSessionRow::from_row(&row).map_err(map_row_decode_err("ui_session"))?;
        let api_key_sha256 = Sha256Hex::parse(&decoded.api_key_sha256)?;
        Ok(Some(UiSession {
            principal: decoded.principal,
            api_key_sha256,
            expires_at: decoded.expires_at,
        }))
    }

    async fn revoke_session(&self, token_sha256: &Sha256Hex) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM ui_sessions WHERE token_sha256 = $1")
            .bind(token_sha256.as_str())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn purge_expired_sessions(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.purge_expired_sessions_impl(now, i64::from(limit))
            .await
    }
}
