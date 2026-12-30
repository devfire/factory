//! Wire DTOs for forge connections and repositories.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use factory_core::forge::{ForgeAccountType, ForgeRepository};
use factory_core::ids::ForgeConnectionId;
use factory_core::model::{CostUsd, LimitCeiling, LimitCeilingPatch, RunLimits};
use factory_core::repository::{
    ForgeConnection, MAX_CONCURRENT_RUNS_CAP, Repository, RepositorySettings,
    RepositorySettingsPatch, RunAccess, WorkflowPolicy,
};
use factory_dsl::{MAX_ENV_VARS, is_reserved_env_name, is_valid_env_name, is_valid_env_value};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{RunLimitsApiDto, ValidationError, schema};

/// Longest GitHub account or repository name accepted.
pub const MAX_FORGE_NAME_BYTES: usize = 100;
/// Most members a repository's run access list may name.
pub const MAX_RUN_ACCESS_USERS: usize = 200;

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

/// Who may start runs and decide their approval gates. Tenant admins and
/// owners always may.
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

/// Field-by-field change to run ceilings. An omitted field leaves that ceiling
/// unchanged; an explicit `null` clears it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunLimitsPatchDto {
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u32>, minimum = 1, maximum = 1000)]
    pub max_transitions: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u32>, minimum = 1, maximum = 200)]
    pub max_agent_invocations: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u32>, minimum = 0, maximum = 50)]
    pub max_repair_iterations: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<i64>, minimum = 1, maximum = 10_000_000_000_i64)]
    pub max_cost_micros_usd: Option<Option<i64>>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u64>, minimum = 1, maximum = 86_400)]
    pub max_active_seconds: Option<Option<u64>>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u64>, minimum = 1, maximum = 2_592_000)]
    pub max_wall_clock_seconds: Option<Option<u64>>,
}

impl From<RunLimitsApiDto> for RunLimitsPatchDto {
    fn from(dto: RunLimitsApiDto) -> Self {
        let RunLimitsApiDto {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_micros_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        } = dto;
        Self {
            max_transitions: Some(max_transitions),
            max_agent_invocations: Some(max_agent_invocations),
            max_repair_iterations: Some(max_repair_iterations),
            max_cost_micros_usd: Some(max_cost_micros_usd),
            max_active_seconds: Some(max_active_seconds),
            max_wall_clock_seconds: Some(max_wall_clock_seconds),
        }
    }
}

impl From<RunLimitsPatchDto> for RunLimitsApiDto {
    fn from(dto: RunLimitsPatchDto) -> Self {
        let RunLimitsPatchDto {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_micros_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        } = dto;
        Self {
            max_transitions: max_transitions.flatten(),
            max_agent_invocations: max_agent_invocations.flatten(),
            max_repair_iterations: max_repair_iterations.flatten(),
            max_cost_micros_usd: max_cost_micros_usd.flatten(),
            max_active_seconds: max_active_seconds.flatten(),
            max_wall_clock_seconds: max_wall_clock_seconds.flatten(),
        }
    }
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
    if let Some((name, _)) = environment
        .iter()
        .find(|(name, _)| is_reserved_env_name(name))
    {
        return Err(ValidationError::Invalid(format!(
            "environment variable `{name}` is reserved by Factory and is never forwarded to the sandbox"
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
    validate_limit_ceiling(&ceiling)
}

/// Validates the set values of a ceiling patch against the same bounds as a
/// full ceiling.
pub(crate) fn validate_ceiling_patch(
    dto: &RunLimitsPatchDto,
) -> Result<LimitCeilingPatch, ValidationError> {
    let RunLimitsPatchDto {
        max_transitions,
        max_agent_invocations,
        max_repair_iterations,
        max_cost_micros_usd,
        max_active_seconds,
        max_wall_clock_seconds,
    } = dto;
    let ceiling = LimitCeiling {
        max_transitions: max_transitions.flatten(),
        max_agent_invocations: max_agent_invocations.flatten(),
        max_repair_iterations: max_repair_iterations.flatten(),
        max_cost_usd: max_cost_micros_usd
            .flatten()
            .map(CostUsd::try_from_micros)
            .transpose()
            .map_err(|e| ValidationError::Invalid(format!("limits.max_cost_micros_usd: {e}")))?,
        max_active_seconds: max_active_seconds.flatten(),
        max_wall_clock_seconds: max_wall_clock_seconds.flatten(),
    };
    validate_limit_ceiling(&ceiling)?;
    Ok(LimitCeilingPatch {
        max_transitions: *max_transitions,
        max_agent_invocations: *max_agent_invocations,
        max_repair_iterations: *max_repair_iterations,
        max_cost_usd: max_cost_micros_usd
            .map(|micros| micros.map(CostUsd::try_from_micros).transpose())
            .transpose()
            .map_err(|e| ValidationError::Invalid(format!("limits.max_cost_micros_usd: {e}")))?,
        max_active_seconds: *max_active_seconds,
        max_wall_clock_seconds: *max_wall_clock_seconds,
    })
}

fn validate_limit_ceiling(ceiling: &LimitCeiling) -> Result<LimitCeiling, ValidationError> {
    let ceiling = ceiling.clone();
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

/// Most repositories one bulk request may register.
pub const MAX_BULK_REGISTRATIONS: usize = 100;

/// How one name in a bulk registration ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BulkCreateOutcomeDto {
    /// Newly registered.
    Registered,
    /// Already registered; a retry of the same request reports this.
    AlreadyRegistered,
    /// Not registered; `error` carries why.
    Failed,
}

/// Per-name result of `POST /v1/repositories/bulk`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkCreateRepositoryResult {
    /// The requested repository name.
    pub name: String,
    /// How this name ended up.
    pub outcome: BulkCreateOutcomeDto,
    /// The registered repository, when it is registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepositoryResponse>,
    /// Why registration failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response body for `POST /v1/repositories/bulk`: one result per
/// requested name, in request order.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkCreateRepositoriesResponse {
    pub results: Vec<BulkCreateRepositoryResult>,
}

/// Request body for `POST /v1/repositories/bulk`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BulkCreateRepositoriesRequest {
    pub connection_id: Uuid,
    /// Repository names within the connection's account.
    #[schema(min_length = 1, max_length = 100, min_items = 1, max_items = 100)]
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
