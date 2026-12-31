//! Local username/password credential operations on PostgreSQL.

use chrono::{DateTime, Utc};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{ExternalIdentity, SyncOutcome};

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::identity_helpers::{revoke_all_user_access, sync_login_in_tx};

impl PgStore {
    pub(super) async fn upsert_local_user_inner(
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

    pub(super) async fn local_password_hash_inner(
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

    pub(super) async fn insert_local_user_if_absent_inner(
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

    pub(super) async fn has_local_user_inner(&self) -> Result<bool, IdentityStoreError> {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM local_credentials)")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| IdentityStoreError::from(map_sqlx_err(e)))
    }
}
