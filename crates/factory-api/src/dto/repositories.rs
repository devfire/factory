//! Wire DTOs for forge connections and repositories.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use factory_core::forge::{ForgeAccountType, ForgeRepository};
use factory_core::ids::{ForgeConnectionId, WorkflowId};
use factory_core::model::{CostUsd, LimitCeiling, RunLimits};
use factory_core::repository::{
    ForgeConnection, MAX_CONCURRENT_RUNS_CAP, Repository, RepositorySettings,
    RepositorySettingsPatch, RunAccess, WorkflowPolicy,
};
use factory_dsl::{MAX_ENV_VARS, is_valid_env_name, is_valid_env_value};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{RunLimitsApiDto, ValidationError, schema};

/// Longest GitHub account or repository name accepted.
pub const MAX_FORGE_NAME_BYTES: usize = 100;
/// Most members a repository's run access list may name.
pub const MAX_RUN_ACCESS_USERS: usize = 200;

pub(crate) fn validate_forge_name(value: &str, field: &str) -> Result<(), ValidationError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_FORGE_NAME_BYTES
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(())
    } else {
        Err(ValidationError::Invalid(format!(
            "{field} must be 1..={MAX_FORGE_NAME_BYTES} letters, digits, `.`, `_` or `-`"
        )))
    }
}

/// Longest git ref accepted for resolution.
const MAX_GIT_REF_BYTES: usize = 255;

/// The forge's form of a caller's ref: `HEAD`, a branch or tag name, or
/// `heads/...` / `tags/...` for `refs/heads/...` / `refs/tags/...`. Other
/// `refs/` namespaces are refused.
pub(crate) fn forge_git_ref(raw: &str) -> Result<String, ValidationError> {
    let short = match raw.strip_prefix("refs/") {
        Some(rest) if rest.starts_with("heads/") || rest.starts_with("tags/") => rest,
        Some(_) => "",
        None => raw,
    };
    if raw.len() <= MAX_GIT_REF_BYTES && factory_dsl::is_valid_branch(short) {
        Ok(short.to_owned())
    } else {
        Err(ValidationError::Invalid(
            "ref must be HEAD, a branch or tag name, refs/heads/... or refs/tags/...".to_owned(),
        ))
    }
}

/// Response body for `GET /v1/repositories/{repository_id}/commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ResolvedRefResponse {
    /// The ref as the caller gave it.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// The commit it pointed at when asked.
    pub base_commit_sha: String,
}

/// Request body for `POST /v1/forge/connections/authorize`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeForgeConnectionRequest {
    /// GitHub organization or user whose App installation to connect.
    #[schema(min_length = 1, max_length = 100, pattern = "^[A-Za-z0-9._-]+$")]
    pub account: String,
}

/// Where to send the person to prove they administer the account.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForgeAuthorizationResponse {
    /// Open in a browser signed in to Factory as the same user and tenant.
    pub authorize_url: String,
    /// Install the App here first if the account does not have it.
    pub install_url: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ForgeAccountTypeDto {
    User,
    Organization,
}

/// A connected GitHub App installation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForgeConnectionResponse {
    pub id: Uuid,
    pub host: String,
    pub installation_id: i64,
    pub account_login: String,
    pub account_type: ForgeAccountTypeDto,
    pub created_at: DateTime<Utc>,
}

impl From<ForgeConnection> for ForgeConnectionResponse {
    fn from(connection: ForgeConnection) -> Self {
        let ForgeConnection {
            id,
            host,
            installation_id,
            account_id: _account_id,
            account_login,
            account_type,
            created_at,
        } = connection;
        Self {
            id: id.as_uuid(),
            host,
            installation_id,
            account_login,
            account_type: match account_type {
                ForgeAccountType::User => ForgeAccountTypeDto::User,
                ForgeAccountType::Organization => ForgeAccountTypeDto::Organization,
            },
            created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForgeConnectionListResponse {
    pub connections: Vec<ForgeConnectionResponse>,
}

/// Who may start runs. Tenant admins and owners always may.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunAccessDto {
    // Braces, not unit variants: serde ignores unknown fields on those.
    Members {},
    Admins {},
    Users {
        #[schema(max_items = 200)]
        user_ids: BTreeSet<Uuid>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowPolicyDto {
    Any,
    SavedOnly,
}

/// Request body for `POST /v1/repositories`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRepositoryRequest {
    pub connection_id: Uuid,
    /// Repository name within the connection's account.
    #[schema(min_length = 1, max_length = 100, pattern = "^[A-Za-z0-9._-]+$")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workflow_id: Option<Uuid>,
    /// Non-secret environment for `command` steps.
    #[serde(default)]
    #[schema(schema_with = schema::environment)]
    pub environment: BTreeMap<String, String>,
    /// Ceiling on every run's budgets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RunLimitsApiDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_access: Option<RunAccessDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_policy: Option<WorkflowPolicyDto>,
    /// Maximum active runs before backlog dispatch pauses (`1..=50`, default `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1, maximum = 50)]
    pub max_concurrent_runs: Option<u32>,
}

// Outer `None`: field omitted. `Some(None)`: explicit `null`.
#[allow(clippy::option_option)]
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Request body for `PATCH /v1/repositories/{repository_id}`. Omitted fields
/// are unchanged.
#[allow(clippy::option_option)]
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRepositoryRequest {
    /// `null` removes the default workflow.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<Uuid>)]
    pub default_workflow_id: Option<Option<Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(schema_with = schema::optional_environment)]
    pub environment: Option<BTreeMap<String, String>>,
    /// Replaces the whole ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RunLimitsApiDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_access: Option<RunAccessDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_policy: Option<WorkflowPolicyDto>,
    /// Maximum active runs before backlog dispatch pauses (`1..=50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1, maximum = 50)]
    pub max_concurrent_runs: Option<u32>,
}

fn validate_environment(
    environment: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, ValidationError> {
    if environment.len() > MAX_ENV_VARS
        || !environment
            .iter()
            .all(|(name, value)| is_valid_env_name(name) && is_valid_env_value(value))
    {
        return Err(ValidationError::Invalid(format!(
            "environment must hold at most {MAX_ENV_VARS} valid variable names and values"
        )));
    }
    Ok(environment)
}

/// Checks a ceiling against the same bounds as a run's own limits.
pub(crate) fn validate_ceiling(dto: &RunLimitsApiDto) -> Result<LimitCeiling, ValidationError> {
    let RunLimitsApiDto {
        max_transitions,
        max_agent_invocations,
        max_repair_iterations,
        max_cost_micros_usd,
        max_active_seconds,
        max_wall_clock_seconds,
    } = *dto;
    let ceiling = LimitCeiling {
        max_transitions,
        max_agent_invocations,
        max_repair_iterations,
        max_cost_usd: max_cost_micros_usd
            .map(CostUsd::try_from_micros)
            .transpose()
            .map_err(|e| ValidationError::Invalid(format!("limits.max_cost_micros_usd: {e}")))?,
        max_active_seconds,
        max_wall_clock_seconds,
    };
    ceiling
        .clamp(&RunLimits::default())
        .map_err(|e| ValidationError::Invalid(e.to_string()))?;
    // Clamping only lowers, so bounds above the defaults are checked apart.
    let mut builder = RunLimits::builder();
    if let Some(v) = ceiling.max_transitions {
        builder = builder.max_transitions(v);
    }
    if let Some(v) = ceiling.max_agent_invocations {
        builder = builder.max_agent_invocations(v);
    }
    if let Some(v) = ceiling.max_repair_iterations {
        builder = builder.max_repair_iterations(v);
    }
    if let Some(v) = ceiling.max_cost_usd {
        builder = builder.max_cost_usd(v);
    }
    if let Some(v) = ceiling.max_active_seconds {
        builder = builder.max_active_seconds(v);
    }
    if let Some(v) = ceiling.max_wall_clock_seconds {
        builder = builder.max_wall_clock_seconds(v);
    }
    builder
        .build()
        .map_err(|e| ValidationError::Invalid(e.to_string()))?;
    Ok(ceiling)
}

fn run_access(dto: RunAccessDto) -> Result<RunAccess, ValidationError> {
    Ok(match dto {
        RunAccessDto::Members {} => RunAccess::Members,
        RunAccessDto::Admins {} => RunAccess::Admins,
        RunAccessDto::Users { user_ids } => {
            if user_ids.len() > MAX_RUN_ACCESS_USERS {
                return Err(ValidationError::Invalid(format!(
                    "run_access.user_ids exceeds max {MAX_RUN_ACCESS_USERS}"
                )));
            }
            RunAccess::Users(user_ids)
        }
    })
}

const fn workflow_policy(dto: WorkflowPolicyDto) -> WorkflowPolicy {
    match dto {
        WorkflowPolicyDto::Any => WorkflowPolicy::Any,
        WorkflowPolicyDto::SavedOnly => WorkflowPolicy::SavedOnly,
    }
}

impl UpdateRepositoryRequest {
    /// Validates the requested changes.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] for invalid environment, limits or access.
    pub fn into_patch(self) -> Result<RepositorySettingsPatch, ValidationError> {
        let Self {
            default_workflow_id,
            environment,
            limits,
            run_access: access,
            workflow_policy: policy,
            max_concurrent_runs,
        } = self;
        if let Some(cap) = max_concurrent_runs
            && !(1..=MAX_CONCURRENT_RUNS_CAP).contains(&cap)
        {
            return Err(ValidationError::Invalid(format!(
                "max_concurrent_runs must be in 1..={MAX_CONCURRENT_RUNS_CAP}"
            )));
        }
        Ok(RepositorySettingsPatch {
            default_workflow_id: default_workflow_id.map(|id| id.map(WorkflowId::from_uuid)),
            environment: environment.map(validate_environment).transpose()?,
            limits: limits.as_ref().map(validate_ceiling).transpose()?,
            run_access: access.map(run_access).transpose()?,
            workflow_policy: policy.map(workflow_policy),
            max_concurrent_runs,
        })
    }
}

impl CreateRepositoryRequest {
    /// Splits the request into its target and validated settings.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] for an invalid name or settings.
    pub fn into_parts(
        self,
    ) -> Result<(ForgeConnectionId, String, RepositorySettings), ValidationError> {
        validate_forge_name(&self.name, "name")?;
        let request = UpdateRepositoryRequest {
            default_workflow_id: Some(self.default_workflow_id),
            environment: Some(self.environment),
            limits: self.limits,
            run_access: self.run_access,
            workflow_policy: self.workflow_policy,
            max_concurrent_runs: self.max_concurrent_runs,
        };
        Ok((
            ForgeConnectionId::from_uuid(self.connection_id),
            self.name,
            request.into_patch()?.apply(RepositorySettings::default()),
        ))
    }
}

/// A registered repository.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RepositoryResponse {
    pub id: Uuid,
    pub connection_id: Uuid,
    pub owner: String,
    pub name: String,
    pub clone_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workflow_id: Option<Uuid>,
    pub environment: BTreeMap<String, String>,
    pub limits: RunLimitsApiDto,
    pub run_access: RunAccessDto,
    pub workflow_policy: WorkflowPolicyDto,
    pub max_concurrent_runs: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Repository> for RepositoryResponse {
    fn from(repository: Repository) -> Self {
        let Repository {
            id,
            connection_id,
            forge_repository_id: _forge_id,
            owner,
            name,
            clone_url,
            settings,
            created_at,
            updated_at,
        } = repository;
        let RepositorySettings {
            default_workflow_id,
            environment,
            limits,
            run_access,
            workflow_policy,
            max_concurrent_runs,
        } = settings;
        Self {
            id: id.as_uuid(),
            connection_id: connection_id.as_uuid(),
            owner,
            name,
            clone_url,
            default_workflow_id: default_workflow_id.map(|id| id.as_uuid()),
            environment,
            limits: RunLimitsApiDto {
                max_transitions: limits.max_transitions,
                max_agent_invocations: limits.max_agent_invocations,
                max_repair_iterations: limits.max_repair_iterations,
                max_cost_micros_usd: limits.max_cost_usd.map(CostUsd::as_micros),
                max_active_seconds: limits.max_active_seconds,
                max_wall_clock_seconds: limits.max_wall_clock_seconds,
            },
            run_access: match run_access {
                RunAccess::Members => RunAccessDto::Members {},
                RunAccess::Admins => RunAccessDto::Admins {},
                RunAccess::Users(user_ids) => RunAccessDto::Users { user_ids },
            },
            workflow_policy: match workflow_policy {
                WorkflowPolicy::Any => WorkflowPolicyDto::Any,
                WorkflowPolicy::SavedOnly => WorkflowPolicyDto::SavedOnly,
            },
            max_concurrent_runs,
            created_at,
            updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RepositoryListResponse {
    pub repositories: Vec<RepositoryResponse>,
}

/// A repository an installation can reach that is not registered yet.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AvailableRepositoryResponse {
    pub owner: String,
    pub name: String,
    pub clone_url: String,
}

impl From<ForgeRepository> for AvailableRepositoryResponse {
    fn from(repository: ForgeRepository) -> Self {
        let ForgeRepository {
            owner,
            name,
            clone_url,
            ..
        } = repository;
        Self {
            owner,
            name,
            clone_url,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AvailableRepositoriesResponse {
    pub repositories: Vec<AvailableRepositoryResponse>,
}

/// Most repositories one bulk request may register.
pub const MAX_BULK_REGISTRATIONS: usize = 100;

/// Request body for `POST /v1/repositories/bulk`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BulkCreateRepositoriesRequest {
    pub connection_id: Uuid,
    /// Repository names within the connection's account.
    #[schema(min_length = 1, max_length = 100, max_items = 100)]
    pub names: Vec<String>,
}

impl BulkCreateRepositoriesRequest {
    /// Splits the request into its target and validated names.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] for an empty or oversized list, or an
    /// invalid name.
    pub fn into_parts(self) -> Result<(ForgeConnectionId, Vec<String>), ValidationError> {
        if self.names.is_empty() || self.names.len() > MAX_BULK_REGISTRATIONS {
            return Err(ValidationError::Invalid(format!(
                "names must hold 1..={MAX_BULK_REGISTRATIONS} entries"
            )));
        }
        for name in &self.names {
            validate_forge_name(name, "names")?;
        }
        Ok((ForgeConnectionId::from_uuid(self.connection_id), self.names))
    }
}

#[cfg(test)]
mod tests {
    use super::forge_git_ref;

    #[test]
    fn refs_are_normalized_and_path_tricks_refused() {
        assert_eq!(forge_git_ref("HEAD").unwrap(), "HEAD");
        assert_eq!(forge_git_ref("release/1.0").unwrap(), "release/1.0");
        assert_eq!(forge_git_ref("refs/heads/main").unwrap(), "heads/main");
        assert_eq!(forge_git_ref("refs/tags/v1").unwrap(), "tags/v1");
        for bad in [
            "",
            "-x",
            "a/../b",
            "../../user",
            "a b",
            "a?b",
            "refs/pull/1/head",
            "refs/",
            "a//b",
            "/main",
        ] {
            assert!(forge_git_ref(bad).is_err(), "{bad}");
        }
        assert!(forge_git_ref(&"a".repeat(256)).is_err());
    }
}
