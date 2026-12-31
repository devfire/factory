//! Tenant-owned forge connections and repositories (issue #145).

use crate::error::RepositoryStoreError;
use crate::forge::{ForgeAccountType, ForgeRepository, RepositoryGrant, VerifiedInstallation};
use crate::identity::AuthContext;
use crate::ids::{ForgeConnectionId, RepositoryId, Sha256Hex};
use crate::model::{LimitCeiling, LimitCeilingPatch};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Largest page of connections or repositories a list returns.
pub const MAX_REPOSITORIES_PAGE: u32 = 500;

/// Keyset cursor for repository lists ordered by `owner ASC, name ASC, id ASC`:
/// the sort key and id of the last row of the previous page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryListCursor {
    pub owner: String,
    pub name: String,
    pub id: RepositoryId,
}
/// Default backlog dispatch concurrency limit for a repository.
pub const DEFAULT_MAX_CONCURRENT_RUNS: u32 = 1;
/// Hard ceiling for a repository's backlog dispatch concurrency limit.
pub const MAX_CONCURRENT_RUNS_CAP: u32 = 50;

/// Who may start runs against a repository and decide their approval
/// gates. Tenant admins and owners always may.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunAccess {
    Members,
    Admins,
    /// Admins, plus these members of the tenant.
    Users(BTreeSet<Uuid>),
}

impl RunAccess {
    #[must_use]
    pub const fn mode_str(&self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Admins => "admins",
            Self::Users(_) => "users",
        }
    }

    #[must_use]
    pub fn permits(&self, auth: &AuthContext) -> bool {
        auth.role.is_admin()
            || match self {
                Self::Members => true,
                Self::Admins => false,
                Self::Users(users) => users.contains(&auth.user_id),
            }
    }
}

/// Which workflows may run against a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowPolicy {
    /// Saved and inline workflows.
    Any,
    /// Only saved workflows, which the tenant can review.
    SavedOnly,
}

db_enum!(WorkflowPolicy, parse_opt {
    Any => "any",
    SavedOnly => "saved_only",
});

/// Admin-controlled settings of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySettings {
    /// Non-secret environment for `command` steps; a step's own `env` wins.
    pub environment: BTreeMap<String, String>,
    pub limits: LimitCeiling,
    pub run_access: RunAccess,
    pub workflow_policy: WorkflowPolicy,
    /// Maximum active runs permitted before backlog dispatch pauses for this
    /// repository (`1..=50`, default `1`). Manual `POST /v1/runs` may bypass
    /// this cap, while still counting toward active runs when dispatching.
    pub max_concurrent_runs: u32,
}

impl Default for RepositorySettings {
    fn default() -> Self {
        Self {
            environment: BTreeMap::new(),
            limits: LimitCeiling::default(),
            run_access: RunAccess::Members,
            workflow_policy: WorkflowPolicy::Any,
            max_concurrent_runs: DEFAULT_MAX_CONCURRENT_RUNS,
        }
    }
}

/// A change to some [`RepositorySettings`]; `None` leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepositorySettingsPatch {
    pub environment: Option<BTreeMap<String, String>>,
    pub limits: Option<LimitCeilingPatch>,
    pub run_access: Option<RunAccess>,
    pub workflow_policy: Option<WorkflowPolicy>,
    pub max_concurrent_runs: Option<u32>,
}

impl RepositorySettingsPatch {
    #[must_use]
    pub fn apply(self, current: RepositorySettings) -> RepositorySettings {
        let Self {
            environment,
            limits,
            run_access,
            workflow_policy,
            max_concurrent_runs,
        } = self;
        let limits = match limits {
            Some(patch) => patch.apply(&current.limits),
            None => current.limits.clone(),
        };
        RepositorySettings {
            environment: environment.unwrap_or(current.environment),
            limits,
            run_access: run_access.unwrap_or(current.run_access),
            workflow_policy: workflow_policy.unwrap_or(current.workflow_policy),
            max_concurrent_runs: max_concurrent_runs.unwrap_or(current.max_concurrent_runs),
        }
    }
}

/// A connected GitHub App installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeConnection {
    pub id: ForgeConnectionId,
    pub host: String,
    pub installation_id: i64,
    pub account_id: i64,
    pub account_login: String,
    pub account_type: ForgeAccountType,
    pub created_at: DateTime<Utc>,
}

/// A registered repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub id: RepositoryId,
    pub connection_id: ForgeConnectionId,
    pub forge_repository_id: i64,
    pub owner: String,
    pub name: String,
    pub clone_url: String,
    pub settings: RepositorySettings,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A pending connect: who asked.
#[derive(Debug, Clone)]
pub struct ForgeConnectRequest {
    pub state_sha256: Sha256Hex,
    pub code_verifier: SecretString,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewRepository {
    pub connection_id: ForgeConnectionId,
    pub forge_repository_id: i64,
    pub owner: String,
    pub name: String,
    pub clone_url: String,
    pub settings: RepositorySettings,
}

/// Tenant-scoped persistence of connections and repositories. A row of
/// another tenant behaves as if it did not exist, and every write requires a
/// tenant admin.
#[async_trait]
pub trait RepositoryStore: Send + Sync + 'static {
    async fn create_connect_request(
        &self,
        auth: &AuthContext,
        request: &ForgeConnectRequest,
    ) -> Result<(), RepositoryStoreError>;

    /// Deletes and returns the unexpired request for `state_sha256`, only if
    /// `auth` is the user and tenant that started it.
    async fn consume_connect_request(
        &self,
        auth: &AuthContext,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ForgeConnectRequest>, RepositoryStoreError>;

    /// Connects an installation. One already connected to any tenant is a
    /// conflict.
    async fn insert_connection(
        &self,
        auth: &AuthContext,
        host: &str,
        installation: &VerifiedInstallation,
        now: DateTime<Utc>,
    ) -> Result<ForgeConnection, RepositoryStoreError>;

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<ForgeConnection>, RepositoryStoreError>;

    async fn get_connection(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
    ) -> Result<ForgeConnection, RepositoryStoreError>;

    /// Disconnects and archives the connection's repositories.
    async fn disconnect(
        &self,
        auth: &AuthContext,
        id: ForgeConnectionId,
        now: DateTime<Utc>,
    ) -> Result<(), RepositoryStoreError>;

    async fn create_repository(
        &self,
        auth: &AuthContext,
        repository: &NewRepository,
        now: DateTime<Utc>,
    ) -> Result<Repository, RepositoryStoreError>;

    /// Lists repositories ordered by `owner ASC, name ASC, id ASC`.
    /// `after` is the keyset cursor of the last row of the previous page
    /// (`None` for the first page).
    async fn list_repositories(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<RepositoryListCursor>,
    ) -> Result<Vec<Repository>, RepositoryStoreError>;

    /// Active registered repositories matching any of
    /// `forge_repositories` by forge id or by owner+name, for discovery
    /// filtering without loading a capped list. The owner+name match
    /// covers a repository recreated under the same name with a new
    /// forge id.
    async fn repositories_by_forge_repositories(
        &self,
        auth: &AuthContext,
        forge_repositories: &[ForgeRepository],
    ) -> Result<Vec<Repository>, RepositoryStoreError>;

    async fn get_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
    ) -> Result<Repository, RepositoryStoreError>;

    /// Applies `patch` atomically: a concurrent update of other settings is
    /// kept.
    async fn update_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        patch: RepositorySettingsPatch,
        now: DateTime<Utc>,
    ) -> Result<Repository, RepositoryStoreError>;

    async fn archive_repository(
        &self,
        auth: &AuthContext,
        id: RepositoryId,
        now: DateTime<Utc>,
    ) -> Result<(), RepositoryStoreError>;

    /// Worker plane: the grant for a claimed task's repository. Fails once
    /// the repository is archived or its connection removed.
    async fn repository_grant(
        &self,
        tenant_id: Uuid,
        id: RepositoryId,
    ) -> Result<RepositoryGrant, RepositoryStoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::TenantRole;

    #[test]
    fn run_access_always_admits_admins() {
        let mut auth = AuthContext::system_for_tenant(Uuid::nil());
        auth.user_id = Uuid::from_u128(7);
        assert!(RunAccess::Members.permits(&auth));
        assert!(!RunAccess::Admins.permits(&auth));
        assert!(!RunAccess::Users(BTreeSet::new()).permits(&auth));
        assert!(RunAccess::Users(BTreeSet::from([auth.user_id])).permits(&auth));
        auth.role = TenantRole::Admin;
        assert!(RunAccess::Admins.permits(&auth));
        assert!(RunAccess::Users(BTreeSet::new()).permits(&auth));
    }
}
