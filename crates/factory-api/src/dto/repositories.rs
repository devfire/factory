//! Wire DTOs for forge connections and repositories.

mod bulk;
mod limits;

pub use bulk::{
    BulkCreateOutcomeDto, BulkCreateRepositoriesRequest, BulkCreateRepositoriesResponse,
    BulkCreateRepositoryResult,
};
pub use limits::{MAX_RUN_ACCESS_USERS, RunAccessDto, RunLimitsPatchDto, WorkflowPolicyDto};
pub(crate) use limits::{validate_ceiling, validate_ceiling_patch};

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use factory_core::forge::{ForgeAccountType, ForgeRepository};
use factory_core::ids::ForgeConnectionId;
use factory_core::model::CostUsd;
use factory_core::repository::{
    ForgeConnection, MAX_CONCURRENT_RUNS_CAP, Repository, RepositorySettings,
    RepositorySettingsPatch, RunAccess, WorkflowPolicy,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use self::limits::{run_access, validate_environment, workflow_policy};
use super::{RunLimitsApiDto, ValidationError, schema};

/// Longest GitHub account or repository name accepted.
pub const MAX_FORGE_NAME_BYTES: usize = 100;

fn validate_forge_name(value: &str, field: &str) -> Result<(), ValidationError> {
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

/// Where to send the person to prove which accounts they administer.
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

/// Request body for `POST /v1/repositories`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRepositoryRequest {
    pub connection_id: Uuid,
    /// Repository name within the connection's account.
    #[schema(min_length = 1, max_length = 100, pattern = "^[A-Za-z0-9._-]+$")]
    pub name: String,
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

/// Request body for `PATCH /v1/repositories/{repository_id}`. Omitted fields
/// are unchanged.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRepositoryRequest {
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(schema_with = schema::environment)]
    pub environment: Option<BTreeMap<String, String>>,
    /// Field-by-field ceiling change: omitted ceilings stay, explicit null clears one.
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = RunLimitsPatchDto)]
    pub limits: Option<RunLimitsPatchDto>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = RunAccessDto)]
    pub run_access: Option<RunAccessDto>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = WorkflowPolicyDto)]
    pub workflow_policy: Option<WorkflowPolicyDto>,
    /// Maximum active runs before backlog dispatch pauses (`1..=50`).
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = u32, minimum = 1, maximum = 50)]
    pub max_concurrent_runs: Option<u32>,
}

impl UpdateRepositoryRequest {
    /// Validates the requested changes.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] for invalid environment, limits or access.
    pub fn into_patch(self) -> Result<RepositorySettingsPatch, ValidationError> {
        let Self {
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
            environment: environment.map(validate_environment).transpose()?,
            limits: limits.as_ref().map(validate_ceiling_patch).transpose()?,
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
            environment: Some(self.environment),
            limits: self.limits.map(RunLimitsPatchDto::from),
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
    pub next_cursor: Option<String>,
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

#[cfg(test)]
mod tests {
    use super::{UpdateRepositoryRequest, forge_git_ref};
    use factory_core::model::{CostUsd, LimitCeiling};
    use factory_core::repository::RepositorySettings;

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

    #[test]
    fn patching_one_ceiling_keeps_the_others_and_null_clears_one() {
        let current = RepositorySettings {
            limits: LimitCeiling {
                max_transitions: Some(20),
                max_agent_invocations: Some(3),
                max_cost_usd: Some(CostUsd::from_usd_whole(5)),
                ..LimitCeiling::default()
            },
            ..RepositorySettings::default()
        };
        let patched = |body: serde_json::Value| {
            let request: UpdateRepositoryRequest = serde_json::from_value(body).unwrap();
            request.into_patch().unwrap().apply(current.clone()).limits
        };
        let updated =
            patched(serde_json::json!({ "limits": { "max_cost_micros_usd": 7_500_000 } }));
        assert_eq!(updated.max_transitions, Some(20));
        assert_eq!(updated.max_agent_invocations, Some(3));
        assert_eq!(
            updated.max_cost_usd.map(CostUsd::as_micros),
            Some(7_500_000)
        );
        let cleared = patched(serde_json::json!({ "limits": { "max_agent_invocations": null } }));
        assert_eq!(cleared.max_transitions, Some(20));
        assert_eq!(cleared.max_agent_invocations, None);
        assert_eq!(
            cleared.max_cost_usd.map(CostUsd::as_micros),
            Some(5_000_000)
        );
    }
}
