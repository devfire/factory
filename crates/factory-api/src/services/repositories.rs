//! Shared repository & forge-connection service used by both `/v1/repositories`
//! and `factory-web` (e.g. `/ui/runs/new`), preserving `no_direct_store_access`.

use std::sync::Arc;

use factory_core::forge::{ForgeConnectApi, ForgeError, ForgeRepository};
use factory_core::identity::AuthContext;
use factory_core::ids::{CommitSha, ForgeConnectionId, RepositoryId};
use factory_core::ports::Clock;
use factory_core::repository::{
    ForgeConnection, NewRepository, Repository, RepositorySettings, RepositorySettingsPatch,
    RepositoryStore,
};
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
        // Only registrations under this connection hide a repository: the
        // same forge repository may be registered under another connection
        // (e.g. after the App was reinstalled), and stays available here.
        Ok(accessible
            .into_iter()
            .filter(|repo| {
                !registered.iter().any(|existing| {
                    existing.connection_id == connection.id
                        && (existing.forge_repository_id == repo.forge_repository_id
                            || (existing.owner.eq_ignore_ascii_case(&repo.owner)
                                && existing.name.eq_ignore_ascii_case(&repo.name)))
                })
            })
            .collect())
    }

    /// Registers several repositories under default settings (tenant admin
    /// only). One installation listing resolves every name: one token
    /// mint/revoke for the whole request instead of two GitHub calls per
    /// name, which let 100 names outrun the 30 s request timeout and lose
    /// every result. The store check for already-registered names is
    /// batched up front and scoped to this connection. Every name is
    /// attempted independently, in input order in the result: a failure is
    /// reported for that name instead of aborting the rest, and an
    /// already-registered name counts as success so the request can be
    /// retried as-is.
    pub async fn create_many(
        &self,
        auth: &AuthContext,
        connection_id: ForgeConnectionId,
        names: Vec<String>,
    ) -> Result<Vec<BulkCreateOutcome>, ApiError> {
        auth.require_admin("registering repositories")?;
        let connection = self.store.get_connection(auth, connection_id).await?;
        let forge = self.forge_api()?;
        let accessible = match forge
            .list_installation_repositories(connection.installation_id)
            .await
        {
            Ok(accessible) => accessible,
            Err(err) => {
                return Ok(names
                    .iter()
                    .map(|name| BulkCreateOutcome {
                        name: name.clone(),
                        kind: BulkCreateOutcomeKind::Failed,
                        repository: None,
                        error: Some(err.to_string()),
                    })
                    .collect());
            }
        };
        // Batched store check, scoped to this connection: a repository
        // registered under another connection does not block registering it
        // here, matching `POST /v1/repositories`.
        let forge_repository_ids: Vec<i64> = accessible
            .iter()
            .map(|repo| repo.forge_repository_id)
            .collect();
        let mut registered: Vec<Repository> = self
            .store
            .repositories_by_forge_ids(auth, &forge_repository_ids)
            .await?
            .into_iter()
            .filter(|existing| existing.connection_id == connection.id)
            .collect();
        let mut outcomes = Vec::with_capacity(names.len());
        for name in &names {
            outcomes.push(
                self.register_bulk_one(auth, &connection, &accessible, &mut registered, name)
                    .await,
            );
        }
        Ok(outcomes)
    }

    /// Resolves and registers one bulk name against the installation
    /// listing, consulting and updating `registered` (this connection's
    /// rows). Never fails the whole request: the outcome is per name.
    async fn register_bulk_one(
        &self,
        auth: &AuthContext,
        connection: &ForgeConnection,
        accessible: &[ForgeRepository],
        registered: &mut Vec<Repository>,
        name: &str,
    ) -> BulkCreateOutcome {
        let failed = |error: String| BulkCreateOutcome {
            name: name.to_owned(),
            kind: BulkCreateOutcomeKind::Failed,
            repository: None,
            error: Some(error),
        };
        // Prefer the account's own repository when names collide; the
        // installation listing holds only repositories of this account.
        let found = accessible
            .iter()
            .find(|repo| {
                repo.name.eq_ignore_ascii_case(name)
                    && repo.owner.eq_ignore_ascii_case(&connection.account_login)
            })
            .or_else(|| {
                accessible
                    .iter()
                    .find(|repo| repo.name.eq_ignore_ascii_case(name))
            });
        let Some(found) = found else {
            return failed(ForgeError::RepositoryNotAccessible.to_string());
        };
        if let Some(existing) = Self::registered_match(registered, found) {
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
            Ok(repository) => {
                registered.push(repository.clone());
                BulkCreateOutcome {
                    name: name.to_owned(),
                    kind: BulkCreateOutcomeKind::Registered,
                    repository: Some(repository),
                    error: None,
                }
            }
            Err(err) => {
                let api = ApiError::from(err);
                // Lost a registration race: the winner is already there.
                if api.status == axum::http::StatusCode::CONFLICT
                    && let Some(existing) = self
                        .find_registered(auth, connection.id, found)
                        .await
                {
                    BulkCreateOutcome {
                        name: name.to_owned(),
                        kind: BulkCreateOutcomeKind::AlreadyRegistered,
                        repository: Some(existing),
                        error: None,
                    }
                } else {
                    failed(api.detail)
                }
            }
        }
    }

    /// The registered row for `found` among `registered`, if any. Matching
    /// by owner/name as well as forge id covers a repository that changed
    /// forge id while keeping its name.
    fn registered_match(registered: &[Repository], found: &ForgeRepository) -> Option<Repository> {
        registered
            .iter()
            .find(|existing| {
                existing.forge_repository_id == found.forge_repository_id
                    || (existing.owner.eq_ignore_ascii_case(&found.owner)
                        && existing.name.eq_ignore_ascii_case(&found.name))
            })
            .cloned()
    }

    /// Re-checks the store after a registration conflict, scoped to the
    /// connection the request targets.
    async fn find_registered(
        &self,
        auth: &AuthContext,
        connection_id: ForgeConnectionId,
        found: &ForgeRepository,
    ) -> Option<Repository> {
        let registered = self
            .store
            .repositories_by_forge_ids(auth, &[found.forge_repository_id])
            .await
            .ok()?;
        let registered: Vec<Repository> = registered
            .into_iter()
            .filter(|existing| existing.connection_id == connection_id)
            .collect();
        Self::registered_match(&registered, found)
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
