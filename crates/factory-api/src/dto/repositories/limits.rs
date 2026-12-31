//! Repository settings, access policies, and run-limit ceiling validation DTOs.

use std::collections::{BTreeMap, BTreeSet};

use factory_core::model::{CostUsd, LimitCeiling, LimitCeilingPatch, RunLimits};
use factory_core::repository::{RunAccess, WorkflowPolicy};
use factory_dsl::{MAX_ENV_VARS, is_reserved_env_name, is_valid_env_name, is_valid_env_value};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::dto::{RunLimitsApiDto, ValidationError};

/// Most members a repository's run access list may name.
pub const MAX_RUN_ACCESS_USERS: usize = 200;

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

/// Field-by-field change to run ceilings. An omitted field leaves that ceiling
/// unchanged; an explicit `null` clears it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunLimitsPatchDto {
    #[serde(
        default,
        deserialize_with = "crate::dto::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u32>, minimum = 1, maximum = 1000)]
    pub max_transitions: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "crate::dto::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u32>, minimum = 1, maximum = 200)]
    pub max_agent_invocations: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "crate::dto::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u32>, minimum = 0, maximum = 50)]
    pub max_repair_iterations: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "crate::dto::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<i64>, minimum = 1, maximum = 10_000_000_000_i64)]
    pub max_cost_micros_usd: Option<Option<i64>>,
    #[serde(
        default,
        deserialize_with = "crate::dto::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<u64>, minimum = 1, maximum = 86_400)]
    pub max_active_seconds: Option<Option<u64>>,
    #[serde(
        default,
        deserialize_with = "crate::dto::double_option",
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

pub(super) fn validate_environment(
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

pub(super) fn run_access(dto: RunAccessDto) -> Result<RunAccess, ValidationError> {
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

pub(super) const fn workflow_policy(dto: WorkflowPolicyDto) -> WorkflowPolicy {
    match dto {
        WorkflowPolicyDto::Any => WorkflowPolicy::Any,
        WorkflowPolicyDto::SavedOnly => WorkflowPolicy::SavedOnly,
    }
}
