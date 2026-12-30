//! Wire DTOs for `/v1/intake-rules` (issue #146 Phase 1).

use chrono::{DateTime, Utc};
use factory_core::ids::{IntakeSourceId, RepositoryId, WorkflowId};
use factory_core::intake::{
    IntakeRule, IntakeRulePatch, NewIntakeRule, TriggerFilter, TriggerKind, WorkPriority,
};
use factory_core::model::{CostUsd, LimitCeiling};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::repositories::{forge_git_ref, validate_ceiling, validate_ceiling_patch};
use super::work_items::{WorkPriorityDto, default_target_ref};
use super::{RunLimitsApiDto, RunLimitsPatchDto, ValidationError, reject_nul, schema};

/// Maximum byte length of an intake rule name.
pub const MAX_RULE_NAME_BYTES: usize = 128;
/// Maximum byte length of a prompt template on an intake rule.
pub const MAX_PROMPT_TEMPLATE_BYTES: usize = 16 * 1024;
/// Maximum byte length of a GitHub label or handle filter value.
pub const MAX_FILTER_TOKEN_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKindDto {
    GithubIssueLabeled,
    GithubIssueAssigned,
    GithubIssueCommentMention,
    GithubSecurityAlert,
    ExternalSource,
}

impl From<TriggerKind> for TriggerKindDto {
    fn from(kind: TriggerKind) -> Self {
        match kind {
            TriggerKind::GithubIssueLabeled => Self::GithubIssueLabeled,
            TriggerKind::GithubIssueAssigned => Self::GithubIssueAssigned,
            TriggerKind::GithubIssueCommentMention => Self::GithubIssueCommentMention,
            TriggerKind::GithubSecurityAlert => Self::GithubSecurityAlert,
            TriggerKind::ExternalSource => Self::ExternalSource,
        }
    }
}

/// Typed trigger filter; its `kind` matches the rule trigger kind.
/// Requests with the `github_security_alert` and `external_source` kinds
/// are refused with `422`: not yet supported, so no such rule can be
/// created or updated until their intake engines land.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TriggerFilterDto {
    GithubIssueLabeled {
        #[schema(min_length = 1, max_length = 128)]
        label: String,
    },
    GithubIssueAssigned {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schema(min_length = 1, max_length = 128)]
        assignee: Option<String>,
    },
    GithubIssueCommentMention {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schema(min_length = 1, max_length = 128)]
        mention_handle: Option<String>,
    },
    /// Not yet supported: requests with this kind are refused with `422`.
    GithubSecurityAlert {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schema(max_items = 8)]
        alert_types: Vec<String>,
    },
    /// Not yet supported: requests with this kind are refused with `422`.
    ExternalSource { source_id: Uuid },
}

impl From<TriggerFilter> for TriggerFilterDto {
    fn from(filter: TriggerFilter) -> Self {
        match filter {
            TriggerFilter::GithubIssueLabeled { label } => Self::GithubIssueLabeled { label },
            TriggerFilter::GithubIssueAssigned { assignee } => {
                Self::GithubIssueAssigned { assignee }
            }
            TriggerFilter::GithubIssueCommentMention { mention_handle } => {
                Self::GithubIssueCommentMention { mention_handle }
            }
            TriggerFilter::GithubSecurityAlert { alert_types } => {
                Self::GithubSecurityAlert { alert_types }
            }
            TriggerFilter::ExternalSource { source_id } => Self::ExternalSource {
                source_id: source_id.as_uuid(),
            },
        }
    }
}

impl TriggerFilterDto {
    /// Validates and converts into the domain [`TriggerFilter`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when any filter string is empty, oversized,
    /// or contains NUL/control bytes.
    pub fn into_domain(self) -> Result<TriggerFilter, ValidationError> {
        let check_tok = |val: &str, field: &str| -> Result<String, ValidationError> {
            reject_nul(val, field)?;
            let trimmed = val.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_FILTER_TOKEN_BYTES
                || trimmed.chars().any(char::is_control)
            {
                return Err(ValidationError::Invalid(format!(
                    "{field} must be 1..={MAX_FILTER_TOKEN_BYTES} printable characters"
                )));
            }
            Ok(trimmed.to_owned())
        };
        Ok(match self {
            Self::GithubIssueLabeled { label } => TriggerFilter::GithubIssueLabeled {
                label: check_tok(&label, "filter.label")?,
            },
            Self::GithubIssueAssigned { assignee } => TriggerFilter::GithubIssueAssigned {
                assignee: assignee
                    .map(|a| check_tok(&a, "filter.assignee"))
                    .transpose()?,
            },
            Self::GithubIssueCommentMention { mention_handle } => {
                TriggerFilter::GithubIssueCommentMention {
                    mention_handle: mention_handle
                        .map(|h| check_tok(&h, "filter.mention_handle"))
                        .transpose()?,
                }
            }
            Self::GithubSecurityAlert { alert_types } => {
                if alert_types.len() > 8 {
                    return Err(ValidationError::Invalid(
                        "filter.alert_types exceeds max 8 entries".to_owned(),
                    ));
                }
                let mut clean = Vec::with_capacity(alert_types.len());
                for t in alert_types {
                    let tok = check_tok(&t, "filter.alert_types")?;
                    if !matches!(
                        tok.as_str(),
                        "dependabot" | "code_scanning" | "secret_scanning"
                    ) {
                        return Err(ValidationError::Invalid(format!(
                            "unknown security alert type `{tok}`"
                        )));
                    }
                    clean.push(tok);
                }
                TriggerFilter::GithubSecurityAlert { alert_types: clean }
            }
            Self::ExternalSource { source_id } => TriggerFilter::ExternalSource {
                source_id: IntakeSourceId::from_uuid(source_id),
            },
        })
    }
}

/// Request body for `POST /v1/intake-rules`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateIntakeRuleRequest {
    pub repository_id: Uuid,
    #[schema(min_length = 1, max_length = 128)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub filter: TriggerFilterDto,
    pub workflow_id: Uuid,
    #[serde(default = "default_target_ref")]
    #[schema(min_length = 1, max_length = 255)]
    pub target_ref: String,
    #[serde(default)]
    pub priority: WorkPriorityDto,
    #[serde(default)]
    #[schema(max_length = 16_384)]
    pub prompt_template: String,
    #[serde(default)]
    #[schema(schema_with = schema::verify_command)]
    pub verify_command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RunLimitsApiDto>,
}

const fn default_true() -> bool {
    true
}

/// Request body for `PATCH /v1/intake-rules/{rule_id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateIntakeRuleRequest {
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = String, min_length = 1, max_length = 128)]
    pub name: Option<String>,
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
    #[schema(value_type = TriggerFilterDto)]
    pub filter: Option<TriggerFilterDto>,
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
    #[schema(value_type = String, min_length = 1, max_length = 255)]
    pub target_ref: Option<String>,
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
    #[schema(value_type = String, max_length = 16_384)]
    pub prompt_template: Option<String>,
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
}

fn validate_rule_name(raw: &str) -> Result<String, ValidationError> {
    reject_nul(raw, "name")?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RULE_NAME_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(ValidationError::Invalid(format!(
            "name must be 1..={MAX_RULE_NAME_BYTES} printable characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_prompt_template(raw: &str) -> Result<String, ValidationError> {
    reject_nul(raw, "prompt_template")?;
    if raw.len() > MAX_PROMPT_TEMPLATE_BYTES {
        return Err(ValidationError::Invalid(format!(
            "prompt_template exceeds max size of {MAX_PROMPT_TEMPLATE_BYTES} bytes"
        )));
    }
    Ok(raw.to_owned())
}

impl CreateIntakeRuleRequest {
    /// Validates and converts into [`NewIntakeRule`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] on invalid name, filter, ref, template, or limits.
    pub fn into_domain(self) -> Result<NewIntakeRule, ValidationError> {
        let name = validate_rule_name(&self.name)?;
        let filter = self.filter.into_domain()?;
        let _ = forge_git_ref(&self.target_ref)?;
        let prompt_template = validate_prompt_template(&self.prompt_template)?;
        let limits = self
            .limits
            .as_ref()
            .map(validate_ceiling)
            .transpose()?
            .unwrap_or_default();
        Ok(NewIntakeRule {
            repository_id: RepositoryId::from_uuid(self.repository_id),
            name,
            enabled: self.enabled,
            filter,
            workflow_id: WorkflowId::from_uuid(self.workflow_id),
            target_ref: self.target_ref,
            priority: self.priority.into(),
            prompt_template,
            verify_command: self.verify_command,
            limits,
            triage_config_json: serde_json::json!({ "mode": "none" }),
        })
    }
}

impl UpdateIntakeRuleRequest {
    /// Validates and converts into [`IntakeRulePatch`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] on invalid fields.
    pub fn into_patch(self) -> Result<IntakeRulePatch, ValidationError> {
        if let Some(ref git_ref) = self.target_ref {
            let _ = forge_git_ref(git_ref)?;
        }
        Ok(IntakeRulePatch {
            name: self.name.as_deref().map(validate_rule_name).transpose()?,
            enabled: self.enabled,
            filter: self.filter.map(TriggerFilterDto::into_domain).transpose()?,
            workflow_id: self.workflow_id.map(WorkflowId::from_uuid),
            target_ref: self.target_ref,
            priority: self.priority.map(WorkPriority::from),
            prompt_template: self
                .prompt_template
                .as_deref()
                .map(validate_prompt_template)
                .transpose()?,
            verify_command: self.verify_command,
            limits: self
                .limits
                .as_ref()
                .map(validate_ceiling_patch)
                .transpose()?,
            triage_config_json: None,
        })
    }
}

/// An intake rule.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IntakeRuleResponse {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub trigger_kind: TriggerKindDto,
    pub filter: TriggerFilterDto,
    pub workflow_id: Uuid,
    pub target_ref: String,
    pub priority: WorkPriorityDto,
    pub prompt_template: String,
    pub verify_command: Vec<String>,
    pub limits: RunLimitsApiDto,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub(super) fn ceiling_dto(limits: &LimitCeiling) -> RunLimitsApiDto {
    RunLimitsApiDto {
        max_transitions: limits.max_transitions,
        max_agent_invocations: limits.max_agent_invocations,
        max_repair_iterations: limits.max_repair_iterations,
        max_cost_micros_usd: limits.max_cost_usd.map(CostUsd::as_micros),
        max_active_seconds: limits.max_active_seconds,
        max_wall_clock_seconds: limits.max_wall_clock_seconds,
    }
}

impl From<IntakeRule> for IntakeRuleResponse {
    fn from(rule: IntakeRule) -> Self {
        Self {
            id: rule.id.as_uuid(),
            repository_id: rule.repository_id.as_uuid(),
            name: rule.name,
            enabled: rule.enabled,
            trigger_kind: rule.filter.trigger_kind().into(),
            filter: rule.filter.into(),
            workflow_id: rule.workflow_id.as_uuid(),
            target_ref: rule.target_ref,
            priority: rule.priority.into(),
            prompt_template: rule.prompt_template,
            verify_command: rule.verify_command,
            limits: ceiling_dto(&rule.limits),
            created_at: rule.created_at,
            updated_at: rule.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IntakeRuleListResponse {
    pub rules: Vec<IntakeRuleResponse>,
    pub next_cursor: Option<String>,
}
