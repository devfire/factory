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

use crate::dto::forge_git_ref;
use crate::error::ApiError;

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

    pub async fn list(&self, auth: &AuthContext, limit: u32) -> Result<Vec<Repository>, ApiError> {
        Ok(self.store.list_repositories(auth, limit).await?)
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
    /// only). The first failure aborts; earlier entries stay registered.
    pub async fn create_many(
        &self,
        auth: &AuthContext,
        connection_id: ForgeConnectionId,
        names: Vec<String>,
    ) -> Result<Vec<Repository>, ApiError> {
        auth.require_admin("registering repositories")?;
        let mut created = Vec::with_capacity(names.len());
        for name in names {
            created.push(
                self.create(auth, connection_id, &name, RepositorySettings::default())
                    .await?,
            );
        }
        Ok(created)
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
