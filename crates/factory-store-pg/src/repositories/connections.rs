//! Forge connect requests and installation connection lifecycle on PostgreSQL.

use chrono::{DateTime, Utc};
use factory_core::error::RepositoryStoreError;
use factory_core::forge::VerifiedInstallation;
use factory_core::identity::AuthContext;
use factory_core::ids::{ForgeConnectionId, Sha256Hex};
use factory_core::repository::{ForgeConnectRequest, ForgeConnection};
use secrecy::{ExposeSecret, SecretString};

use super::rows::ConnectionRow;
use crate::PgStore;
use crate::db::{is_unique_violation, map_sqlx_err};
use crate::intake::work_item_rows::cancel_pending_for_connection_tx;

impl PgStore {
    pub(super) async fn create_connect_request_inner(
        &self,
        auth: &AuthContext,
        request: &ForgeConnectRequest,
    ) -> Result<(), RepositoryStoreError> {
        auth.require_admin("connecting a GitHub App installation")?;
        sqlx::query("DELETE FROM forge_connect_requests WHERE expires_at <= $1")
            .bind(request.created_at)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        sqlx::query(
            "INSERT INTO forge_connect_requests \
             (state_sha256, code_verifier, tenant_id, user_id, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(request.state_sha256.as_str())
        .bind(request.code_verifier.expose_secret())
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(request.expires_at)
        .bind(request.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(super) async fn consume_connect_request_inner(
        &self,
        auth: &AuthContext,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ForgeConnectRequest>, RepositoryStoreError> {
        let row: Option<(String, DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
            "DELETE FROM forge_connect_requests \
             WHERE state_sha256 = $1 AND tenant_id = $2 AND user_id = $3 AND expires_at > $4 \
             RETURNING code_verifier, expires_at, created_at",
        )
        .bind(state_sha256.as_str())
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(
            row.map(|(verifier, expires_at, created_at)| ForgeConnectRequest {
                state_sha256: state_sha256.clone(),
                code_verifier: SecretString::from(verifier),
                tenant_id: auth.tenant_id,
                user_id: auth.user_id,
                expires_at,
                created_at,
            }),
        )
    }

    pub(super) async fn insert_connection_inner(
        &self,
        auth: &AuthContext,
        host: &str,
        installation: &VerifiedInstallation,
        now: DateTime<Utc>,
    ) -> Result<ForgeConnection, RepositoryStoreError> {
        auth.require_admin("connecting a GitHub App installation")?;
        let id = ForgeConnectionId::new();
        let inserted = sqlx::query(
            "INSERT INTO forge_connections \
             (id, tenant_id, host, installation_id, account_id, account_login, account_type, \
              created_by_user_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(id.as_uuid())
        .bind(auth.tenant_id)
        .bind(host)
        .bind(installation.installation_id)
        .bind(installation.account_id)
        .bind(&installation.account_login)
        .bind(installation.account_type.as_str())
        .bind(auth.user_id)
        .bind(now)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => Ok(ForgeConnection {
                id,
                host: host.to_owned(),
                installation_id: installation.installation_id,
                account_id: installation.account_id,
                account_login: installation.account_login.clone(),
                account_type: installation.account_type,
                created_at: now,
            }),
            Err(err) if is_unique_violation(&err, None) => {
                Err(RepositoryStoreError::RepositoryConflict {
                    reason: "this installation is already connected".to_owned(),
                })
            }
            Err(err) => Err(RepositoryStoreError::from(map_sqlx_err(err))),
        }
    }

    pub(super) async fn list_connections_inner(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<ForgeConnection>, RepositoryStoreError> {
        sqlx::query_as::<_, ConnectionRow>(
            "SELECT id, host, installation_id, account_id, account_login, account_type, created_at \
             FROM forge_connections WHERE tenant_id = $1 AND disconnected_at IS NULL \
             ORDER BY account_login, id LIMIT $2",
        )
        .bind(auth.tenant_id)
        .bind(i64::from(factory_core::repository::MAX_REPOSITORIES_PAGE))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .into_iter()
        .map(|row| row.into_domain().map_err(Into::into))
        .collect()
    }

    pub(super) async fn get_connection_inner(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
    ) -> Result<ForgeConnection, RepositoryStoreError> {
        sqlx::query_as::<_, ConnectionRow>(
            "SELECT id, host, installation_id, account_id, account_login, account_type, created_at \
             FROM forge_connections WHERE tenant_id = $1 AND id = $2 AND disconnected_at IS NULL",
        )
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RepositoryStoreError::ForgeConnectionNotFound(id))?
        .into_domain()
        .map_err(Into::into)
    }

    pub(super) async fn disconnect_inner(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
        now: DateTime<Utc>,
    ) -> Result<(), RepositoryStoreError> {
        auth.require_admin("disconnecting a GitHub App installation")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let updated = sqlx::query(
            "UPDATE forge_connections SET disconnected_at = $1 \
             WHERE tenant_id = $2 AND id = $3 AND disconnected_at IS NULL",
        )
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if updated.rows_affected() == 0 {
            return Err(RepositoryStoreError::ForgeConnectionNotFound(id));
        }
        sqlx::query(
            "UPDATE repositories SET archived_at = $1, updated_at = $1 \
             WHERE tenant_id = $2 AND connection_id = $3 AND archived_at IS NULL",
        )
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        cancel_pending_for_connection_tx(
            &mut tx,
            auth.tenant_id,
            id.as_uuid(),
            "forge connection disconnected",
            now,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| RepositoryStoreError::from(map_sqlx_err(e)))
    }
}
