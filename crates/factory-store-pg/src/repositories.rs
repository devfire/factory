//! Forge connections and repositories (issue #145). Every query filters on
//! the tenant, so another tenant's row is indistinguishable from a missing one.

mod connections;
mod rows;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::RepositoryStoreError;
use factory_core::forge::{ForgeRepository, RepositoryGrant, VerifiedInstallation};
use factory_core::identity::AuthContext;
use factory_core::ids::{ForgeConnectionId, RepositoryId, Sha256Hex};
use factory_core::repository::{
    ForgeConnectRequest, ForgeConnection, NewRepository, Repository, RepositoryListCursor,
    RepositorySettingsPatch, RepositoryStore,
};
use uuid::Uuid;

#[allow(unused_imports)]
pub(crate) use self::rows::{
    RepositoryLookupError, RepositoryRow, decode_repository_settings,
    lock_repository_for_no_key_update_tx, lock_repository_tx,
};
use self::rows::{select_repository, write_references_tx};
use crate::PgStore;
use crate::db::{encode_json, is_unique_violation, map_sqlx_err};
use crate::intake::work_item_rows::cancel_pending_for_repository_tx;

#[async_trait]
impl RepositoryStore for PgStore {
    async fn create_connect_request(
        &self,
        auth: &AuthContext,
        request: &ForgeConnectRequest,
    ) -> Result<(), RepositoryStoreError> {
        self.create_connect_request_inner(auth, request).await
    }

    async fn consume_connect_request(
        &self,
        auth: &AuthContext,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ForgeConnectRequest>, RepositoryStoreError> {
        self.consume_connect_request_inner(auth, state_sha256, now)
            .await
    }

    async fn insert_connection(
        &self,
        auth: &AuthContext,
        host: &str,
        installation: &VerifiedInstallation,
        now: DateTime<Utc>,
    ) -> Result<ForgeConnection, RepositoryStoreError> {
        self.insert_connection_inner(auth, host, installation, now)
            .await
    }

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<ForgeConnection>, RepositoryStoreError> {
        self.list_connections_inner(auth).await
    }

    async fn get_connection(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
    ) -> Result<ForgeConnection, RepositoryStoreError> {
        self.get_connection_inner(auth, id).await
    }

    async fn disconnect(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
        now: DateTime<Utc>,
    ) -> Result<(), RepositoryStoreError> {
        self.disconnect_inner(auth, id, now).await
    }

    async fn create_repository(
        &self,
        auth: &AuthContext,
        repository: &NewRepository,
        now: DateTime<Utc>,
    ) -> Result<Repository, RepositoryStoreError> {
        auth.require_admin("registering repositories")?;
        let NewRepository {
            connection_id,
            forge_repository_id,
            owner,
            name,
            clone_url,
            settings,
        } = repository;
        let id = RepositoryId::new();
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Share-locked so a concurrent disconnect cannot leave this behind.
        let connected: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM forge_connections \
             WHERE tenant_id = $1 AND id = $2 AND disconnected_at IS NULL FOR SHARE",
        )
        .bind(auth.tenant_id)
        .bind(connection_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if connected.is_none() {
            return Err(RepositoryStoreError::ForgeConnectionNotFound(
                *connection_id,
            ));
        }
        let max_concurrent_runs = i32::try_from(settings.max_concurrent_runs).map_err(|_| {
            RepositoryStoreError::InvalidRepositoryRequest {
                reason: "max_concurrent_runs out of range".to_owned(),
            }
        })?;
        let inserted = sqlx::query(
            "INSERT INTO repositories \
             (id, tenant_id, connection_id, forge_repository_id, owner, name, clone_url, \
              environment_json, limits_json, run_access, workflow_policy, \
              max_concurrent_runs, created_by_user_id, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)",
        )
        .bind(id.as_uuid())
        .bind(auth.tenant_id)
        .bind(connection_id.as_uuid())
        .bind(forge_repository_id)
        .bind(owner)
        .bind(name)
        .bind(clone_url)
        .bind(encode_json(&settings.environment)?)
        .bind(encode_json(&settings.limits)?)
        .bind(settings.run_access.mode_str())
        .bind(settings.workflow_policy.as_str())
        .bind(max_concurrent_runs)
        .bind(auth.user_id)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = inserted {
            return Err(if is_unique_violation(&err, None) {
                RepositoryStoreError::RepositoryConflict {
                    reason: format!("{owner}/{name} is already registered"),
                }
            } else {
                RepositoryStoreError::from(map_sqlx_err(err))
            });
        }
        write_references_tx(&mut tx, auth.tenant_id, id.as_uuid(), settings).await?;
        let created = lock_repository_tx(&mut tx, auth.tenant_id, id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(created)
    }

    async fn list_repositories(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<RepositoryListCursor>,
    ) -> Result<Vec<Repository>, RepositoryStoreError> {
        let (after_owner, after_name, after_id) = after.map_or((None, None, None), |c| {
            (Some(c.owner), Some(c.name), Some(c.id.as_uuid()))
        });
        sqlx::query_as::<_, RepositoryRow>(select_repository!(
            "AND ($2::text IS NULL OR (r.owner, r.name, r.id) > ($2, $3, $4)) \
             ORDER BY r.owner, r.name, r.id LIMIT $5"
        ))
        .bind(auth.tenant_id)
        .bind(after_owner)
        .bind(after_name)
        .bind(after_id)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .into_iter()
        .map(|row| row.into_domain().map_err(Into::into))
        .collect()
    }

    async fn repositories_by_forge_repositories(
        &self,
        auth: &AuthContext,
        forge_repositories: &[ForgeRepository],
    ) -> Result<Vec<Repository>, RepositoryStoreError> {
        if forge_repositories.is_empty() {
            return Ok(Vec::new());
        }
        let forge_repository_ids: Vec<i64> = forge_repositories
            .iter()
            .map(|repo| repo.forge_repository_id)
            .collect();
        let owners: Vec<&str> = forge_repositories
            .iter()
            .map(|repo| repo.owner.as_str())
            .collect();
        let names: Vec<&str> = forge_repositories
            .iter()
            .map(|repo| repo.name.as_str())
            .collect();
        sqlx::query_as::<_, RepositoryRow>(select_repository!(
            "AND EXISTS (SELECT 1 FROM unnest($2::bigint[], $3::text[], $4::text[]) \
             AS f(forge_repository_id, owner, name) \
             WHERE r.forge_repository_id = f.forge_repository_id \
             OR (lower(r.owner) = lower(f.owner) AND lower(r.name) = lower(f.name))) \
             ORDER BY r.owner, r.name, r.id"
        ))
        .bind(auth.tenant_id)
        .bind(forge_repository_ids)
        .bind(owners)
        .bind(names)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .into_iter()
        .map(|row| row.into_domain().map_err(Into::into))
        .collect()
    }

    async fn get_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
    ) -> Result<Repository, RepositoryStoreError> {
        sqlx::query_as::<_, RepositoryRow>(select_repository!("AND r.id = $2"))
            .bind(auth.tenant_id)
            .bind(id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(RepositoryStoreError::RepositoryNotFound(id))?
            .into_domain()
            .map_err(Into::into)
    }

    async fn update_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        patch: RepositorySettingsPatch,
        now: DateTime<Utc>,
    ) -> Result<Repository, RepositoryStoreError> {
        auth.require_admin("updating repositories")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let locked: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM repositories \
             WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL FOR UPDATE",
        )
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if locked.is_none() {
            return Err(RepositoryStoreError::RepositoryNotFound(id));
        }
        // Read in a second statement: one that waited for the lock would still
        // see the run users from before the update it waited for.
        let current = lock_repository_tx(&mut tx, auth.tenant_id, id).await?;
        let settings = patch.apply(current.settings);
        write_references_tx(&mut tx, auth.tenant_id, id.as_uuid(), &settings).await?;
        let max_concurrent_runs = i32::try_from(settings.max_concurrent_runs).map_err(|_| {
            RepositoryStoreError::InvalidRepositoryRequest {
                reason: "max_concurrent_runs out of range".to_owned(),
            }
        })?;
        sqlx::query(
            "UPDATE repositories SET environment_json = $1, \
                    limits_json = $2, run_access = $3, workflow_policy = $4, \
                    max_concurrent_runs = $5, updated_at = $6 \
             WHERE tenant_id = $7 AND id = $8",
        )
        .bind(encode_json(&settings.environment)?)
        .bind(encode_json(&settings.limits)?)
        .bind(settings.run_access.mode_str())
        .bind(settings.workflow_policy.as_str())
        .bind(max_concurrent_runs)
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let updated = lock_repository_tx(&mut tx, auth.tenant_id, id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    async fn archive_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        now: DateTime<Utc>,
    ) -> Result<(), RepositoryStoreError> {
        auth.require_admin("removing repositories")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let updated = sqlx::query(
            "UPDATE repositories SET archived_at = $1, updated_at = $1 \
             WHERE tenant_id = $2 AND id = $3 AND archived_at IS NULL",
        )
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if updated.rows_affected() == 0 {
            return Err(RepositoryStoreError::RepositoryNotFound(id));
        }
        cancel_pending_for_repository_tx(&mut tx, auth.tenant_id, id, "repository archived", now)
            .await?;
        tx.commit()
            .await
            .map_err(|e| RepositoryStoreError::from(map_sqlx_err(e)))
    }

    async fn repository_grant(
        &self,
        tenant_id: Uuid,
        id: RepositoryId,
    ) -> Result<RepositoryGrant, RepositoryStoreError> {
        let row: Option<(String, i64, i64, String, String)> = sqlx::query_as(
            "SELECT c.host, c.installation_id, r.forge_repository_id, r.owner, r.name \
             FROM repositories r \
             JOIN forge_connections c ON c.tenant_id = r.tenant_id AND c.id = r.connection_id \
             WHERE r.tenant_id = $1 AND r.id = $2 \
               AND r.archived_at IS NULL AND c.disconnected_at IS NULL",
        )
        .bind(tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let (host, installation_id, forge_repository_id, owner, name) =
            row.ok_or(RepositoryStoreError::RepositoryNotFound(id))?;
        Ok(RepositoryGrant {
            host,
            installation_id,
            forge_repository_id,
            owner,
            name,
        })
    }
}
