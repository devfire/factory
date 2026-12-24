//! Forge connections and repositories (issue #145). Every query filters on
//! the tenant, so another tenant's row is indistinguishable from a missing one.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::forge::{ForgeAccountType, RepositoryGrant, VerifiedInstallation};
use factory_core::identity::AuthContext;
use factory_core::ids::{ForgeConnectionId, RepositoryId, Sha256Hex, WorkflowId};
use factory_core::model::LimitCeiling;
use factory_core::repository::{
    ForgeConnectRequest, ForgeConnection, NewRepository, Repository, RepositorySettings,
    RepositorySettingsPatch, RepositoryStore, RunAccess, WorkflowPolicy,
};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::intake::work_item_rows::{
    cancel_pending_for_connection_tx, cancel_pending_for_repository_tx,
};

#[derive(FromRow)]
struct ConnectionRow {
    id: Uuid,
    host: String,
    installation_id: i64,
    account_id: i64,
    account_login: String,
    account_type: String,
    created_at: DateTime<Utc>,
}

impl ConnectionRow {
    fn into_domain(self) -> Result<ForgeConnection, StoreError> {
        let account_type =
            ForgeAccountType::parse(&self.account_type).ok_or_else(|| StoreError::Decode {
                entity: "forge_connection",
                message: format!("unknown account_type {:?}", self.account_type),
                source: None,
            })?;
        Ok(ForgeConnection {
            id: ForgeConnectionId::from_uuid(self.id),
            host: self.host,
            installation_id: self.installation_id,
            account_id: self.account_id,
            account_login: self.account_login,
            account_type,
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct RepositoryRow {
    id: Uuid,
    connection_id: Uuid,
    forge_repository_id: i64,
    owner: String,
    name: String,
    clone_url: String,
    default_workflow_id: Option<Uuid>,
    environment_json: serde_json::Value,
    limits_json: serde_json::Value,
    run_access: String,
    workflow_policy: String,
    max_concurrent_runs: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    run_users: Vec<Uuid>,
}

fn decode_json<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
    column: &str,
) -> Result<T, StoreError> {
    serde_json::from_value(value).map_err(|e| StoreError::Decode {
        entity: "repository",
        message: format!("invalid {column}: {e}"),
        source: Some(Box::new(e)),
    })
}

fn encode_json<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, StoreError> {
    serde_json::to_value(value).map_err(|e| StoreError::Backend {
        message: format!("serialize failed: {e}"),
        source: Some(Box::new(e)),
    })
}

impl RepositoryRow {
    pub(crate) fn into_domain(self) -> Result<Repository, StoreError> {
        let unknown = |column: &str, value: &str| StoreError::Decode {
            entity: "repository",
            message: format!("unknown {column} {value:?}"),
            source: None,
        };
        let run_access = match self.run_access.as_str() {
            "members" => RunAccess::Members,
            "admins" => RunAccess::Admins,
            "users" => RunAccess::Users(self.run_users.into_iter().collect()),
            other => return Err(unknown("run_access", other)),
        };
        let workflow_policy = WorkflowPolicy::parse(&self.workflow_policy)
            .ok_or_else(|| unknown("workflow_policy", &self.workflow_policy))?;
        let environment: BTreeMap<String, String> =
            decode_json(self.environment_json, "environment_json")?;
        let limits: LimitCeiling = decode_json(self.limits_json, "limits_json")?;
        let max_concurrent_runs =
            u32::try_from(self.max_concurrent_runs).map_err(|_| StoreError::Decode {
                entity: "repository",
                message: format!("invalid max_concurrent_runs {}", self.max_concurrent_runs),
                source: None,
            })?;
        Ok(Repository {
            id: RepositoryId::from_uuid(self.id),
            connection_id: ForgeConnectionId::from_uuid(self.connection_id),
            forge_repository_id: self.forge_repository_id,
            owner: self.owner,
            name: self.name,
            clone_url: self.clone_url,
            settings: RepositorySettings {
                default_workflow_id: self.default_workflow_id.map(WorkflowId::from_uuid),
                environment,
                limits,
                run_access,
                workflow_policy,
                max_concurrent_runs,
            },
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

macro_rules! select_repository {
    ($tail:literal) => {
        concat!(
            "SELECT r.id, r.connection_id, r.forge_repository_id, r.owner, r.name, r.clone_url, \
                    r.default_workflow_id, r.environment_json, r.limits_json, r.run_access, \
                    r.workflow_policy, r.max_concurrent_runs, r.created_at, r.updated_at, \
                    ARRAY(SELECT u.user_id FROM repository_run_users u \
                          WHERE u.tenant_id = r.tenant_id AND u.repository_id = r.id) AS run_users \
             FROM repositories r WHERE r.tenant_id = $1 AND r.archived_at IS NULL ",
            $tail
        )
    };
}

/// An active repository of `tenant_id`, share-locked against archiving.
pub(crate) async fn lock_repository_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    id: RepositoryId,
) -> Result<Repository, StoreError> {
    sqlx::query_as::<_, RepositoryRow>(select_repository!("AND r.id = $2 FOR SHARE OF r"))
        .bind(tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::RepositoryNotFound(id))?
        .into_domain()
}

/// Locks an active repository `FOR NO KEY UPDATE` during backlog dispatch so
/// concurrent dispatchers serialize on `max_concurrent_runs` without blocking
/// foreign-key checks from unrelated inserts.
pub(crate) async fn lock_repository_for_no_key_update_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    id: RepositoryId,
) -> Result<Option<Repository>, StoreError> {
    sqlx::query_as::<_, RepositoryRow>(select_repository!("AND r.id = $2 FOR NO KEY UPDATE OF r"))
        .bind(tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .map(RepositoryRow::into_domain)
        .transpose()
}

/// Writes the settings that live outside the repository row, after checking
/// that everything they reference belongs to the tenant.
async fn write_references_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    repository_id: Uuid,
    settings: &RepositorySettings,
) -> Result<(), StoreError> {
    let invalid = |reason: &str| StoreError::InvalidRepositoryRequest {
        reason: reason.to_owned(),
    };
    if let Some(workflow_id) = settings.default_workflow_id {
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT archived_at IS NULL FROM workflows WHERE tenant_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(tenant_id)
        .bind(workflow_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        match active {
            None => return Err(StoreError::WorkflowNotFound(workflow_id)),
            Some(false) => return Err(StoreError::WorkflowArchived(workflow_id)),
            Some(true) => {}
        }
    }
    sqlx::query("DELETE FROM repository_run_users WHERE tenant_id = $1 AND repository_id = $2")
        .bind(tenant_id)
        .bind(repository_id)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    let RunAccess::Users(users) = &settings.run_access else {
        return Ok(());
    };
    let users: Vec<Uuid> = users.iter().copied().collect();
    let inserted = sqlx::query(
        "INSERT INTO repository_run_users (tenant_id, repository_id, user_id) \
         SELECT tenant_id, $2, user_id FROM tenant_memberships \
         WHERE tenant_id = $1 AND user_id = ANY($3)",
    )
    .bind(tenant_id)
    .bind(repository_id)
    .bind(&users)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .rows_affected();
    if u64::try_from(users.len()).ok() != Some(inserted) {
        return Err(invalid(
            "run_access names a user who is not a tenant member",
        ));
    }
    Ok(())
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

#[async_trait]
impl RepositoryStore for PgStore {
    async fn create_connect_request(
        &self,
        auth: &AuthContext,
        request: &ForgeConnectRequest,
    ) -> Result<(), StoreError> {
        auth.require_admin("connecting a GitHub App installation")?;
        sqlx::query("DELETE FROM forge_connect_requests WHERE expires_at <= $1")
            .bind(request.created_at)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        sqlx::query(
            "INSERT INTO forge_connect_requests \
             (state_sha256, code_verifier, tenant_id, user_id, account, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(request.state_sha256.as_str())
        .bind(request.code_verifier.expose_secret())
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(&request.account)
        .bind(request.expires_at)
        .bind(request.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn consume_connect_request(
        &self,
        auth: &AuthContext,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ForgeConnectRequest>, StoreError> {
        let row: Option<(String, String, DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
            "DELETE FROM forge_connect_requests \
             WHERE state_sha256 = $1 AND tenant_id = $2 AND user_id = $3 AND expires_at > $4 \
             RETURNING code_verifier, account, expires_at, created_at",
        )
        .bind(state_sha256.as_str())
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.map(
            |(verifier, account, expires_at, created_at)| ForgeConnectRequest {
                state_sha256: state_sha256.clone(),
                code_verifier: SecretString::from(verifier),
                tenant_id: auth.tenant_id,
                user_id: auth.user_id,
                account,
                expires_at,
                created_at,
            },
        ))
    }

    async fn insert_connection(
        &self,
        auth: &AuthContext,
        host: &str,
        installation: &VerifiedInstallation,
        now: DateTime<Utc>,
    ) -> Result<ForgeConnection, StoreError> {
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
            Err(err) if is_unique_violation(&err) => Err(StoreError::RepositoryConflict {
                reason: "this installation is already connected".to_owned(),
            }),
            Err(err) => Err(map_sqlx_err(err)),
        }
    }

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<ForgeConnection>, StoreError> {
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
        .map(ConnectionRow::into_domain)
        .collect()
    }

    async fn get_connection(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
    ) -> Result<ForgeConnection, StoreError> {
        sqlx::query_as::<_, ConnectionRow>(
            "SELECT id, host, installation_id, account_id, account_login, account_type, created_at \
             FROM forge_connections WHERE tenant_id = $1 AND id = $2 AND disconnected_at IS NULL",
        )
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::ForgeConnectionNotFound(id))?
        .into_domain()
    }

    async fn disconnect(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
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
            return Err(StoreError::ForgeConnectionNotFound(id));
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
        tx.commit().await.map_err(map_sqlx_err)
    }

    async fn create_repository(
        &self,
        auth: &AuthContext,
        repository: &NewRepository,
        now: DateTime<Utc>,
    ) -> Result<Repository, StoreError> {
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
            return Err(StoreError::ForgeConnectionNotFound(*connection_id));
        }
        let max_concurrent_runs = i32::try_from(settings.max_concurrent_runs).map_err(|_| {
            StoreError::InvalidRepositoryRequest {
                reason: "max_concurrent_runs out of range".to_owned(),
            }
        })?;
        let inserted = sqlx::query(
            "INSERT INTO repositories \
             (id, tenant_id, connection_id, forge_repository_id, owner, name, clone_url, \
              default_workflow_id, environment_json, limits_json, run_access, workflow_policy, \
              max_concurrent_runs, created_by_user_id, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $9, $10, $11, $12, $13, $14, $14)",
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
            return Err(if is_unique_violation(&err) {
                StoreError::RepositoryConflict {
                    reason: format!("{owner}/{name} is already registered"),
                }
            } else {
                map_sqlx_err(err)
            });
        }
        write_references_tx(&mut tx, auth.tenant_id, id.as_uuid(), settings).await?;
        sqlx::query("UPDATE repositories SET default_workflow_id = $1 WHERE id = $2")
            .bind(settings.default_workflow_id.map(|w| w.as_uuid()))
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let created = lock_repository_tx(&mut tx, auth.tenant_id, id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(created)
    }

    async fn list_repositories(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<Repository>, StoreError> {
        sqlx::query_as::<_, RepositoryRow>(select_repository!(
            "ORDER BY r.owner, r.name, r.id LIMIT $2"
        ))
        .bind(auth.tenant_id)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .into_iter()
        .map(RepositoryRow::into_domain)
        .collect()
    }

    async fn get_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
    ) -> Result<Repository, StoreError> {
        sqlx::query_as::<_, RepositoryRow>(select_repository!("AND r.id = $2"))
            .bind(auth.tenant_id)
            .bind(id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(StoreError::RepositoryNotFound(id))?
            .into_domain()
    }

    async fn update_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        patch: RepositorySettingsPatch,
        now: DateTime<Utc>,
    ) -> Result<Repository, StoreError> {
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
            return Err(StoreError::RepositoryNotFound(id));
        }
        // Read in a second statement: one that waited for the lock would still
        // see the run users from before the update it waited for.
        let current = lock_repository_tx(&mut tx, auth.tenant_id, id).await?;
        let settings = patch.apply(current.settings);
        write_references_tx(&mut tx, auth.tenant_id, id.as_uuid(), &settings).await?;
        let max_concurrent_runs = i32::try_from(settings.max_concurrent_runs).map_err(|_| {
            StoreError::InvalidRepositoryRequest {
                reason: "max_concurrent_runs out of range".to_owned(),
            }
        })?;
        sqlx::query(
            "UPDATE repositories SET default_workflow_id = $1, environment_json = $2, \
                    limits_json = $3, run_access = $4, workflow_policy = $5, \
                    max_concurrent_runs = $6, updated_at = $7 \
             WHERE tenant_id = $8 AND id = $9",
        )
        .bind(settings.default_workflow_id.map(|w| w.as_uuid()))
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
    ) -> Result<(), StoreError> {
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
            return Err(StoreError::RepositoryNotFound(id));
        }
        cancel_pending_for_repository_tx(&mut tx, auth.tenant_id, id, "repository archived", now)
            .await?;
        tx.commit().await.map_err(map_sqlx_err)
    }

    async fn repository_grant(
        &self,
        tenant_id: Uuid,
        id: RepositoryId,
    ) -> Result<RepositoryGrant, StoreError> {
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
            row.ok_or(StoreError::RepositoryNotFound(id))?;
        Ok(RepositoryGrant {
            host,
            installation_id,
            forge_repository_id,
            owner,
            name,
        })
    }
}
