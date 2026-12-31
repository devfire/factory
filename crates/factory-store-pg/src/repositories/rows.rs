//! Row types, settings decoding, and transactional lock/reference helpers for
//! forge connections and repositories.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use factory_core::error::{
    IntakeStoreError, RepositoryStoreError, RunStoreError, SharedStoreError,
};
use factory_core::forge::ForgeAccountType;
use factory_core::ids::{ForgeConnectionId, RepositoryId};
use factory_core::model::LimitCeiling;
use factory_core::repository::{
    ForgeConnection, Repository, RepositorySettings, RunAccess, WorkflowPolicy,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::db::{decode_json, map_sqlx_err};

#[derive(FromRow)]
pub(super) struct ConnectionRow {
    id: Uuid,
    host: String,
    installation_id: i64,
    account_id: i64,
    account_login: String,
    account_type: String,
    created_at: DateTime<Utc>,
}

impl ConnectionRow {
    pub(super) fn into_domain(self) -> Result<ForgeConnection, SharedStoreError> {
        let account_type = ForgeAccountType::parse(&self.account_type).ok_or_else(|| {
            SharedStoreError::Decode {
                entity: "forge_connection",
                message: format!("unknown account_type {:?}", self.account_type),
                source: None,
            }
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
    environment_json: serde_json::Value,
    limits_json: serde_json::Value,
    run_access: String,
    workflow_policy: String,
    max_concurrent_runs: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    run_users: Vec<Uuid>,
}

/// Shared decoding of the repositories settings columns, used by both
/// `RepositoryRow` and the webhook repo-target lookup so invalid stored
/// values (notably `max_concurrent_runs`) are rejected identically.
pub(crate) fn decode_repository_settings(
    environment_json: serde_json::Value,
    limits_json: serde_json::Value,
    run_access: &str,
    run_users: Vec<Uuid>,
    workflow_policy: &str,
    max_concurrent_runs: i32,
) -> Result<RepositorySettings, SharedStoreError> {
    let unknown = |column: &str, value: &str| SharedStoreError::Decode {
        entity: "repository",
        message: format!("unknown {column} {value:?}"),
        source: None,
    };
    let run_access = match run_access {
        "members" => RunAccess::Members,
        "admins" => RunAccess::Admins,
        "users" => RunAccess::Users(run_users.into_iter().collect()),
        other => return Err(unknown("run_access", other)),
    };
    let workflow_policy = WorkflowPolicy::parse(workflow_policy)
        .ok_or_else(|| unknown("workflow_policy", workflow_policy))?;
    let environment: BTreeMap<String, String> =
        decode_json(environment_json, "repository", "environment_json")?;
    let limits: LimitCeiling = decode_json(limits_json, "repository", "limits_json")?;
    let max_concurrent_runs =
        u32::try_from(max_concurrent_runs).map_err(|_| SharedStoreError::Decode {
            entity: "repository",
            message: format!("invalid max_concurrent_runs {max_concurrent_runs}"),
            source: None,
        })?;
    Ok(RepositorySettings {
        environment,
        limits,
        run_access,
        workflow_policy,
        max_concurrent_runs,
    })
}

impl RepositoryRow {
    pub(crate) fn into_domain(self) -> Result<Repository, SharedStoreError> {
        let settings = decode_repository_settings(
            self.environment_json,
            self.limits_json,
            &self.run_access,
            self.run_users,
            &self.workflow_policy,
            self.max_concurrent_runs,
        )?;
        Ok(Repository {
            id: RepositoryId::from_uuid(self.id),
            connection_id: ForgeConnectionId::from_uuid(self.connection_id),
            forge_repository_id: self.forge_repository_id,
            owner: self.owner,
            name: self.name,
            clone_url: self.clone_url,
            settings,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

macro_rules! select_repository {
    ($tail:literal) => {
        concat!(
            "SELECT r.id, r.connection_id, r.forge_repository_id, r.owner, r.name, r.clone_url, \
                    r.environment_json, r.limits_json, r.run_access, \
                    r.workflow_policy, r.max_concurrent_runs, r.created_at, r.updated_at, \
                    ARRAY(SELECT u.user_id FROM repository_run_users u \
                          WHERE u.tenant_id = r.tenant_id AND u.repository_id = r.id) AS run_users \
             FROM repositories r WHERE r.tenant_id = $1 AND r.archived_at IS NULL ",
            $tail
        )
    };
}
pub(super) use select_repository;

/// Narrow error returned by [`lock_repository_tx`], shared across repository,
/// intake, and run-creation transactions. Every variant maps losslessly into
/// each caller's area error.
pub(crate) enum RepositoryLookupError {
    NotFound(RepositoryId),
    Shared(SharedStoreError),
}

impl From<SharedStoreError> for RepositoryLookupError {
    fn from(err: SharedStoreError) -> Self {
        Self::Shared(err)
    }
}

macro_rules! impl_from_repository_lookup {
    ($($target:ident),+ $(,)?) => {
        $(
            impl From<RepositoryLookupError> for $target {
                fn from(err: RepositoryLookupError) -> Self {
                    match err {
                        RepositoryLookupError::NotFound(id) => Self::RepositoryNotFound(id),
                        RepositoryLookupError::Shared(shared) => Self::from(shared),
                    }
                }
            }
        )+
    };
}

impl_from_repository_lookup!(RepositoryStoreError, IntakeStoreError, RunStoreError);

/// An active repository of `tenant_id`, share-locked against archiving.
pub(crate) async fn lock_repository_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    id: RepositoryId,
) -> Result<Repository, RepositoryLookupError> {
    sqlx::query_as::<_, RepositoryRow>(select_repository!("AND r.id = $2 FOR SHARE OF r"))
        .bind(tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RepositoryLookupError::NotFound(id))?
        .into_domain()
        .map_err(Into::into)
}

/// Locks an active repository `FOR NO KEY UPDATE` during backlog dispatch so
/// concurrent dispatchers serialize on `max_concurrent_runs` without blocking
/// foreign-key checks from unrelated inserts.
pub(crate) async fn lock_repository_for_no_key_update_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    id: RepositoryId,
) -> Result<Option<Repository>, SharedStoreError> {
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
pub(super) async fn write_references_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    repository_id: Uuid,
    settings: &RepositorySettings,
) -> Result<(), RepositoryStoreError> {
    let invalid = |reason: &str| RepositoryStoreError::InvalidRepositoryRequest {
        reason: reason.to_owned(),
    };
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
