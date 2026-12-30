//! Wire DTOs for `/v1/schedules` (issue #146 Phase 3).

use chrono::{DateTime, Utc};
use factory_core::ids::{RepositoryId, WorkflowId};
use factory_core::intake::{
    CronSchedule, MisfirePolicy, OverlapPolicy, Schedule, ScheduleFiring, ScheduleFiringOutcome,
    SchedulePatch, ScheduleSpec, WorkPriority,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::intake_rules::ceiling_dto;
use super::repositories::{forge_git_ref, validate_ceiling, validate_ceiling_patch};
use super::work_items::{WorkPriorityDto, default_target_ref};
use super::{
    MAX_PROMPT_BYTES, RunLimitsApiDto, RunLimitsPatchDto, ValidationError, reject_nul, schema,
};

const MAX_SCHEDULE_NAME_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicyDto {
    /// Drop a firing while the previous one is still active.
    #[default]
    Skip,
    /// Add every firing to the backlog.
    Queue,
}

impl From<OverlapPolicy> for OverlapPolicyDto {
    fn from(policy: OverlapPolicy) -> Self {
        match policy {
            OverlapPolicy::Skip => Self::Skip,
            OverlapPolicy::Queue => Self::Queue,
        }
    }
}

impl From<OverlapPolicyDto> for OverlapPolicy {
    fn from(dto: OverlapPolicyDto) -> Self {
        match dto {
            OverlapPolicyDto::Skip => Self::Skip,
            OverlapPolicyDto::Queue => Self::Queue,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MisfirePolicyDto {
    /// Fire once to catch up after downtime.
    #[default]
    FireOnce,
    /// Drop a firing more than five minutes late.
    Skip,
}

impl From<MisfirePolicy> for MisfirePolicyDto {
    fn from(policy: MisfirePolicy) -> Self {
        match policy {
            MisfirePolicy::FireOnce => Self::FireOnce,
            MisfirePolicy::Skip => Self::Skip,
        }
    }
}

impl From<MisfirePolicyDto> for MisfirePolicy {
    fn from(dto: MisfirePolicyDto) -> Self {
        match dto {
            MisfirePolicyDto::FireOnce => Self::FireOnce,
            MisfirePolicyDto::Skip => Self::Skip,
        }
    }
}

fn validate_name(raw: &str) -> Result<String, ValidationError> {
    reject_nul(raw, "name")?;
    let name = raw.trim();
    if name.is_empty() || name.len() > MAX_SCHEDULE_NAME_BYTES || name.chars().any(char::is_control)
    {
        return Err(ValidationError::Invalid(format!(
            "name must be 1..={MAX_SCHEDULE_NAME_BYTES} printable characters"
        )));
    }
    Ok(name.to_owned())
}

fn validate_cron(raw: &str) -> Result<String, ValidationError> {
    let expr = raw.trim();
    CronSchedule::parse(expr).map_err(|e| ValidationError::Invalid(format!("cron_expr: {e}")))?;
    Ok(expr.to_owned())
}

fn validate_prompt(raw: String) -> Result<String, ValidationError> {
    reject_nul(&raw, "prompt")?;
    if raw.trim().is_empty() || raw.len() > MAX_PROMPT_BYTES {
        return Err(ValidationError::Invalid(format!(
            "prompt must be 1..={MAX_PROMPT_BYTES} bytes"
        )));
    }
    Ok(raw)
}

/// Request body for `POST /v1/schedules`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateScheduleRequest {
    pub repository_id: Uuid,
    #[schema(min_length = 1, max_length = 128)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Five-field UTC cron expression: minute hour day month weekday.
    #[schema(min_length = 9, max_length = 128, example = "0 3 * * 1")]
    pub cron_expr: String,
    #[serde(default = "default_target_ref")]
    #[schema(min_length = 1, max_length = 255)]
    pub target_ref: String,
    #[schema(min_length = 1, max_length = 65_536)]
    pub prompt: String,
    pub workflow_id: Uuid,
    #[serde(default)]
    #[schema(schema_with = schema::verify_command)]
    pub verify_command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RunLimitsApiDto>,
    #[serde(default)]
    pub priority: WorkPriorityDto,
    #[serde(default)]
    pub overlap_policy: OverlapPolicyDto,
    #[serde(default)]
    pub misfire_policy: MisfirePolicyDto,
}

const fn default_true() -> bool {
    true
}

impl CreateScheduleRequest {
    /// Validates and converts into a [`ScheduleSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] on an invalid name, cron, ref, prompt, or limits.
    pub fn into_domain(self) -> Result<ScheduleSpec, ValidationError> {
        let _ = forge_git_ref(&self.target_ref)?;
        Ok(ScheduleSpec {
            repository_id: RepositoryId::from_uuid(self.repository_id),
            name: validate_name(&self.name)?,
            enabled: self.enabled,
            cron_expr: validate_cron(&self.cron_expr)?,
            target_ref: self.target_ref,
            prompt: validate_prompt(self.prompt)?,
            workflow_id: WorkflowId::from_uuid(self.workflow_id),
            verify_command: self.verify_command,
            limits: self
                .limits
                .as_ref()
                .map(validate_ceiling)
                .transpose()?
                .unwrap_or_default(),
            priority: self.priority.into(),
            overlap_policy: self.overlap_policy.into(),
            misfire_policy: self.misfire_policy.into(),
        })
    }
}

/// Request body for `PATCH /v1/schedules/{schedule_id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateScheduleRequest {
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = String, min_length = 1, max_length = 128)]
    pub name: Option<String>,
    /// Re-enabling clears the failure count and schedules from now.
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = bool)]
    pub enabled: Option<bool>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = String, min_length = 9, max_length = 128)]
    pub cron_expr: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = String, min_length = 1, max_length = 255)]
    pub target_ref: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = String, min_length = 1, max_length = 65_536)]
    pub prompt: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Uuid)]
    pub workflow_id: Option<Uuid>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(schema_with = schema::verify_command)]
    pub verify_command: Option<Vec<String>>,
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
    #[schema(value_type = WorkPriorityDto)]
    pub priority: Option<WorkPriorityDto>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = OverlapPolicyDto)]
    pub overlap_policy: Option<OverlapPolicyDto>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = MisfirePolicyDto)]
    pub misfire_policy: Option<MisfirePolicyDto>,
}

impl UpdateScheduleRequest {
    /// Validates and converts into a [`SchedulePatch`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] on invalid fields.
    pub fn into_patch(self) -> Result<SchedulePatch, ValidationError> {
        if let Some(git_ref) = &self.target_ref {
            let _ = forge_git_ref(git_ref)?;
        }
        Ok(SchedulePatch {
            name: self.name.as_deref().map(validate_name).transpose()?,
            enabled: self.enabled,
            cron_expr: self.cron_expr.as_deref().map(validate_cron).transpose()?,
            target_ref: self.target_ref,
            prompt: self.prompt.map(validate_prompt).transpose()?,
            workflow_id: self.workflow_id.map(WorkflowId::from_uuid),
            verify_command: self.verify_command,
            limits: self
                .limits
                .as_ref()
                .map(validate_ceiling_patch)
                .transpose()?,
            priority: self.priority.map(WorkPriority::from),
            overlap_policy: self.overlap_policy.map(OverlapPolicy::from),
            misfire_policy: self.misfire_policy.map(MisfirePolicy::from),
        })
    }
}

/// Outcome recorded for a handled schedule occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFiringOutcomeDto {
    Enqueued,
    SkippedOverlap,
    SkippedMisfire,
    Failed,
}

impl From<ScheduleFiringOutcome> for ScheduleFiringOutcomeDto {
    fn from(outcome: ScheduleFiringOutcome) -> Self {
        match outcome {
            ScheduleFiringOutcome::Enqueued => Self::Enqueued,
            ScheduleFiringOutcome::SkippedOverlap => Self::SkippedOverlap,
            ScheduleFiringOutcome::SkippedMisfire => Self::SkippedMisfire,
            ScheduleFiringOutcome::Failed => Self::Failed,
        }
    }
}

/// One recorded firing of a recurring schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScheduleFiringResponse {
    pub scheduled_for: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_item_id: Option<Uuid>,
    pub outcome: ScheduleFiringOutcomeDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub fired_at: DateTime<Utc>,
}

impl From<ScheduleFiring> for ScheduleFiringResponse {
    fn from(firing: ScheduleFiring) -> Self {
        Self {
            scheduled_for: firing.scheduled_for,
            work_item_id: firing.work_item_id.map(|id| id.as_uuid()),
            outcome: firing.outcome.into(),
            reason: firing.reason,
            fired_at: firing.fired_at,
        }
    }
}

/// A recurring schedule.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScheduleResponse {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub cron_expr: String,
    pub target_ref: String,
    pub prompt: String,
    pub workflow_id: Uuid,
    pub verify_command: Vec<String>,
    pub limits: RunLimitsApiDto,
    pub priority: WorkPriorityDto,
    pub overlap_policy: OverlapPolicyDto,
    pub misfire_policy: MisfirePolicyDto,
    pub next_fire_at: DateTime<Utc>,
    /// Next retry attempt for a failed due occurrence, when a retry is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Most recent recorded firing outcomes for this schedule, newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_firings: Vec<ScheduleFiringResponse>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ScheduleResponse {
    /// Attaches recent firing records to the response.
    #[must_use]
    pub fn with_recent_firings(mut self, firings: Vec<ScheduleFiring>) -> Self {
        self.recent_firings = firings
            .into_iter()
            .map(ScheduleFiringResponse::from)
            .collect();
        self
    }
}

impl From<Schedule> for ScheduleResponse {
    fn from(schedule: Schedule) -> Self {
        let spec = schedule.spec;
        Self {
            id: schedule.id.as_uuid(),
            repository_id: spec.repository_id.as_uuid(),
            name: spec.name,
            enabled: spec.enabled,
            cron_expr: spec.cron_expr,
            target_ref: spec.target_ref,
            prompt: spec.prompt,
            workflow_id: spec.workflow_id.as_uuid(),
            verify_command: spec.verify_command,
            limits: ceiling_dto(&spec.limits),
            priority: spec.priority.into(),
            overlap_policy: spec.overlap_policy.into(),
            misfire_policy: spec.misfire_policy.into(),
            next_fire_at: schedule.next_fire_at,
            retry_at: schedule.retry_at,
            last_fired_at: schedule.last_fired_at,
            consecutive_failures: schedule.consecutive_failures,
            last_error: schedule.last_error,
            recent_firings: Vec::new(),
            created_at: schedule.created_at,
            updated_at: schedule.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScheduleListResponse {
    pub schedules: Vec<ScheduleResponse>,
    pub next_cursor: Option<String>,
}
