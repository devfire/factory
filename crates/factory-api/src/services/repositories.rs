//! Shared repository & forge-connection service used by both `/v1/repositories`
//! and `factory-web` (e.g. `/ui/runs/new`), preserving `no_direct_store_access`.

use std::sync::Arc;

use factory_core::forge::{ForgeConnectApi, ForgeRepository};
use factory_core::identity::AuthContext;
use factory_core::ids::{CommitSha, ForgeConnectionId, RepositoryId};
use factory_core::ports::Clock;
use factory_core::repository::{
    ForgeConnection, NewRepository, Repository, RepositorySettings, RepositorySettingsPatch,
    RepositoryStore,
};
use tokio::sync::Semaphore;

use crate::dto::forge_git_ref;
use crate::error::ApiError;

/// How one name in a bulk registration ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkCreateOutcomeKind {
    /// Newly registered.
    Registered,
    /// Already registered; returned as-is so a retry succeeds.
    AlreadyRegistered,
    /// Not registered; `error` carries why.
    Failed,
}

/// Per-name result of a bulk registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkCreateOutcome {
    /// The requested repository name.
    pub name: String,
    /// How this name ended up.
    pub kind: BulkCreateOutcomeKind,
    /// The registered (or already-registered) repository, if any.
    pub repository: Option<Repository>,
    /// Why registration failed, if it did.
    pub error: Option<String>,
}

/// Forge lookups per bulk request stay bounded like backlog dispatches.
const MAX_BULK_CONCURRENCY: usize = 4;

#[derive(Clone)]
pub struct RepositoryService {
    store: Arc<dyn RepositoryStore>,
    forge: Option<Arc<dyn ForgeConnectApi>>,
    clock: Arc<dyn Clock>,
}

impl RepositoryService {
    #[must_use]
    pub fn new(
        store: Arc<dyn RepositoryStore>,
        forge: Option<Arc<dyn ForgeConnectApi>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            forge,
            clock,
        }
    }

    pub async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<ForgeConnection>, ApiError> {
        Ok(self.store.list_connections(auth).await?)
    }

    pub async fn disconnect(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
    ) -> Result<(), ApiError> {
        Ok(self.store.disconnect(auth, id, self.clock.now()).await?)
    }

    pub async fn create(
        &self,
        auth: &AuthContext,
        connection_id: ForgeConnectionId,
        name: &str,
        settings: RepositorySettings,
    ) -> Result<Repository, ApiError> {
        auth.require_admin("registering repositories")?;
        let connection = self.store.get_connection(auth, connection_id).await?;
        let forge = self.forge_api()?;
        let found = forge
            .find_repository(connection.installation_id, &connection.account_login, name)
            .await?;
        Ok(self
            .store
            .create_repository(
                auth,
                &NewRepository {
                    connection_id,
                    forge_repository_id: found.forge_repository_id,
                    owner: found.owner,
                    name: found.name,
                    clone_url: found.clone_url,
                    settings,
                },
                self.clock.now(),
            )
            .await?)
    }

    pub async fn list(
        &self,
        auth: &AuthContext,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Repository>, ApiError> {
        Ok(self.store.list_repositories(auth, limit, offset).await?)
    }

    /// Repositories the connection's installation can reach that the tenant
    /// has not registered yet (tenant admin only).
    pub async fn available_repositories(
        &self,
        auth: &AuthContext,
        connection_id: ForgeConnectionId,
    ) -> Result<Vec<ForgeRepository>, ApiError> {
        auth.require_admin("listing available repositories")?;
        let connection = self.store.get_connection(auth, connection_id).await?;
        let forge = self.forge_api()?;
        let accessible = forge
            .list_installation_repositories(connection.installation_id)
            .await?;
        let forge_repository_ids: Vec<i64> = accessible
            .iter()
            .map(|repo| repo.forge_repository_id)
            .collect();
        let registered = self
            .store
            .repositories_by_forge_ids(auth, &forge_repository_ids)
            .await?;
        Ok(accessible
            .into_iter()
            .filter(|repo| {
                !registered.iter().any(|existing| {
                    existing.forge_repository_id == repo.forge_repository_id
                        || (existing.owner.eq_ignore_ascii_case(&repo.owner)
                            && existing.name.eq_ignore_ascii_case(&repo.name))
                })
            })
            .collect())
    }

    /// Registers several repositories under default settings (tenant admin
    /// only). Every name is attempted independently, in input order in the
    /// result, with bounded concurrency: a failure is reported for that
    /// name instead of aborting the rest, and an already-registered name
    /// counts as success so the request can be retried as-is.
    pub async fn create_many(
        &self,
        auth: &AuthContext,
        connection_id: ForgeConnectionId,
        names: Vec<String>,
    ) -> Result<Vec<BulkCreateOutcome>, ApiError> {
        auth.require_admin("registering repositories")?;
        let connection = Arc::new(self.store.get_connection(auth, connection_id).await?);
        let forge: Arc<dyn ForgeConnectApi> = self
            .forge
            .clone()
            .ok_or_else(|| ApiError::service_unavailable("no GitHub App is configured"))?;
        let semaphore = Arc::new(Semaphore::new(MAX_BULK_CONCURRENCY));
        let mut handles = Vec::with_capacity(names.len());
        for name in &names {
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| ApiError::internal("bulk registration semaphore closed"))?;
            let service = self.clone();
            let auth = auth.clone();
            let connection = Arc::clone(&connection);
            let forge = Arc::clone(&forge);
            let name = name.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                service
                    .register_bulk_one(&auth, &connection, &forge, &name)
                    .await
            }));
        }
        let mut outcomes = Vec::with_capacity(handles.len());
        for (name, handle) in names.into_iter().zip(handles) {
            outcomes.push(match handle.await {
                Ok(outcome) => outcome,
                Err(err) => BulkCreateOutcome {
                    name,
                    kind: BulkCreateOutcomeKind::Failed,
                    repository: None,
                    error: Some(format!("bulk registration task failed: {err}")),
                },
            });
        }
        Ok(outcomes)
    }

    async fn register_bulk_one(
        &self,
        auth: &AuthContext,
        connection: &ForgeConnection,
        forge: &Arc<dyn ForgeConnectApi>,
        name: &str,
    ) -> BulkCreateOutcome {
        let failed = |error: String| BulkCreateOutcome {
            name: name.to_owned(),
            kind: BulkCreateOutcomeKind::Failed,
            repository: None,
            error: Some(error),
        };
        let found = match forge
            .find_repository(connection.installation_id, &connection.account_login, name)
            .await
        {
            Ok(found) => found,
            Err(err) => return failed(err.to_string()),
        };
        if let Some(existing) = self.find_registered(auth, &found).await {
            return BulkCreateOutcome {
                name: name.to_owned(),
                kind: BulkCreateOutcomeKind::AlreadyRegistered,
                repository: Some(existing),
                error: None,
            };
        }
        match self
            .store
            .create_repository(
                auth,
                &NewRepository {
                    connection_id: connection.id,
                    forge_repository_id: found.forge_repository_id,
                    owner: found.owner.clone(),
                    name: found.name.clone(),
                    clone_url: found.clone_url.clone(),
                    settings: RepositorySettings::default(),
                },
                self.clock.now(),
            )
            .await
        {
            Ok(repository) => BulkCreateOutcome {
                name: name.to_owned(),
                kind: BulkCreateOutcomeKind::Registered,
                repository: Some(repository),
                error: None,
            },
            Err(err) => {
                let api = ApiError::from(err);
                // Lost a registration race: the winner is already there.
                if api.status == axum::http::StatusCode::CONFLICT
                    && let Some(existing) = self.find_registered(auth, &found).await
                {
                    return BulkCreateOutcome {
                        name: name.to_owned(),
                        kind: BulkCreateOutcomeKind::AlreadyRegistered,
                        repository: Some(existing),
                        error: None,
                    };
                }
                failed(api.detail)
            }
        }
    }

    async fn find_registered(
        &self,
        auth: &AuthContext,
        found: &ForgeRepository,
    ) -> Option<Repository> {
        self.store
            .repositories_by_forge_ids(auth, &[found.forge_repository_id])
            .await
            .ok()?
            .into_iter()
            .find(|existing| {
                existing.forge_repository_id == found.forge_repository_id
                    || (existing.owner.eq_ignore_ascii_case(&found.owner)
                        && existing.name.eq_ignore_ascii_case(&found.name))
            })
    }

    pub async fn get(&self, auth: &AuthContext, id: RepositoryId) -> Result<Repository, ApiError> {
        Ok(self.store.get_repository(auth, id).await?)
    }

    pub async fn update(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        patch: RepositorySettingsPatch,
    ) -> Result<Repository, ApiError> {
        Ok(self
            .store
            .update_repository(auth, id, patch, self.clock.now())
            .await?)
    }

    pub async fn delete(&self, auth: &AuthContext, id: RepositoryId) -> Result<(), ApiError> {
        Ok(self
            .store
            .archive_repository(auth, id, self.clock.now())
            .await?)
    }

    /// Resolves `git_ref` (`HEAD`, branch/tag, `refs/heads/...`) through the
    /// deployment's GitHub App, enforcing `repository.settings.run_access`.
    pub async fn resolve_ref(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        git_ref: &str,
    ) -> Result<CommitSha, ApiError> {
        let repository = self.store.get_repository(auth, id).await?;
        if !repository.settings.run_access.permits(auth) {
            return Err(ApiError::forbidden(
                "you may not start runs against this repository",
            ));
        }
        let reference = forge_git_ref(git_ref)?;
        let forge = self.forge_api()?;
        let grant = self.store.repository_grant(auth.tenant_id, id).await?;
        Ok(forge.resolve_commit(&grant, &reference).await?)
    }

    fn forge_api(&self) -> Result<&dyn ForgeConnectApi, ApiError> {
        self.forge
            .as_deref()
            .ok_or_else(|| ApiError::service_unavailable("no GitHub App is configured"))
    }
}
