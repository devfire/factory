use super::repo_url::{validate_base_commit_sha, validate_repo_url};
use factory_core::ids::{ApprovalId, RepositoryId};
use factory_core::model::{
    ApprovalDecision, CostUsd, CreateRunRequest, RunLimits, RunTarget, RunWorkflowSource,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use super::schema;
use super::workflows::resolve_run_workflow_source;

pub const MAX_PROMPT_BYTES: usize = 64 * 1024;
pub const MAX_WORKFLOW_YAML_BYTES: usize = 64 * 1024;
pub const MAX_WORKFLOW_NAME_BYTES: usize = 128;
pub const MAX_VERIFY_ARGS: usize = 64;
pub const MAX_VERIFY_ARG_BYTES: usize = 1024;
pub const MAX_FEEDBACK_BYTES: usize = 16 * 1024;
pub const MAX_RUNS_LIST_LIMIT: u32 = 200;
pub const DEFAULT_RUNS_LIST_LIMIT: u32 = 50;
pub const MAX_EVENTS_LIST_LIMIT: u32 = 500;
pub const DEFAULT_EVENTS_LIST_LIMIT: u32 = 100;

/// Rejects NUL bytes in a string destined for Postgres: text columns reject
/// `\0` with SQLSTATE `22021`, which would otherwise surface as HTTP `500`.
/// Returns `422` via [`ValidationError`] instead.
pub(crate) fn reject_nul(value: &str, field: &str) -> Result<(), ValidationError> {
    if value.contains('\0') {
        return Err(ValidationError::Invalid(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(())
}

/// Validation errors returned as `422 Unprocessable Entity`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
}

/// Request body for `POST /v1/workflows/validate`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateWorkflowApiRequest {
    /// At most 65536 bytes.
    #[schema(min_length = 1, max_length = 65_536)]
    pub workflow_yaml: String,
}

/// Optional per-run budget overrides on `POST /v1/runs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunLimitsApiDto {
    #[schema(minimum = 1, maximum = 1000)]
    pub max_transitions: Option<u32>,
    #[schema(minimum = 1, maximum = 200)]
    pub max_agent_invocations: Option<u32>,
    #[schema(minimum = 0, maximum = 50)]
    pub max_repair_iterations: Option<u32>,
    #[schema(minimum = 1, maximum = 10_000_000_000_i64)]
    pub max_cost_micros_usd: Option<i64>,
    #[schema(minimum = 1, maximum = 86_400)]
    pub max_active_seconds: Option<u64>,
    #[schema(minimum = 1, maximum = 2_592_000)]
    pub max_wall_clock_seconds: Option<u64>,
}

/// Request body for `POST /v1/runs`.
///
/// Target: exactly one of `repository_id` and `repo_url`.
///
/// Workflow, one of:
/// - saved: `workflow_id`, optionally `workflow_revision`;
/// - inline: `workflow_yaml`, optionally `workflow_name`;
/// - the repository's default: none of those four fields, with `repository_id`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRunApiRequest {
    /// Registered repository to work on. Exactly one of `repository_id` and
    /// `repo_url` is required; only a registered repository gets forge
    /// credentials, so only it can be pushed to privately or opened a pull
    /// request against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<Uuid>,
    /// Bare repository URL, reached without any forge credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 2048)]
    pub repo_url: Option<String>,
    /// Full commit ID; refs are rejected.
    #[schema(pattern = "^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")]
    pub base_commit_sha: String,
    /// At most 65536 bytes, not blank.
    #[schema(min_length = 1, max_length = 65_536)]
    pub prompt: String,
    /// Saved workflow ID (mutually exclusive with `workflow_name` + `workflow_yaml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<Uuid>,
    /// Optional revision number when `workflow_id` is set (defaults to latest revision).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1)]
    pub workflow_revision: Option<u32>,
    /// Inline workflow name (optional when `workflow_yaml` is set; derived from the YAML
    /// `name:` field when omitted, must match it when supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 128)]
    pub workflow_name: Option<String>,
    /// Inline workflow definition YAML, at most 65536 bytes. Omit together
    /// with `workflow_id` to run the repository's default workflow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 65_536)]
    pub workflow_yaml: Option<String>,
    /// Tenant LLM provider connections for an **inline** run (issue #52).
    /// Rejected on saved-workflow runs; validated same-tenant, ≤1 per kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 64)]
    pub llm_provider_ids: Vec<Uuid>,
    /// Tenant MCP servers for an **inline** run (admin-gated in store).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 64)]
    pub mcp_server_ids: Vec<Uuid>,
    #[serde(default)]
    #[schema(schema_with = schema::verify_command)]
    pub verify_command: Vec<String>,
    #[serde(default)]
    pub limits: Option<RunLimitsApiDto>,
}

impl CreateRunApiRequest {
    /// Converts this wire request into a validated domain request.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::Invalid`] if `repo_url` or `base_commit_sha` fail their
    /// validators, if `prompt` or `workflow_yaml` are empty or oversized, if a supplied
    /// `workflow_name` is empty, oversized, or does not match the YAML `name:` field
    /// (when omitted it is derived from it), if the workflow YAML fails DSL
    /// parsing/validation, if any `verify_command` argument is empty or oversized, or if
    /// any supplied run limit is out of range.
    pub fn into_domain(self, allow_local_repos: bool) -> Result<CreateRunRequest, ValidationError> {
        let target = match (self.repository_id, self.repo_url) {
            (Some(id), None) => RunTarget::Repository(RepositoryId::from_uuid(id)),
            (None, Some(url)) => {
                validate_repo_url(&url, allow_local_repos)?;
                RunTarget::Url(url)
            }
            _ => {
                return Err(ValidationError::Invalid(
                    "exactly one of repository_id and repo_url is required".to_owned(),
                ));
            }
        };
        let base_commit_sha = validate_base_commit_sha(&self.base_commit_sha)?;

        reject_nul(&self.prompt, "prompt")?;
        if self.prompt.trim().is_empty() {
            return Err(ValidationError::Invalid(
                "prompt must not be empty".to_owned(),
            ));
        }
        if self.prompt.len() > MAX_PROMPT_BYTES {
            return Err(ValidationError::Invalid(format!(
                "prompt exceeds max size of {MAX_PROMPT_BYTES} bytes"
            )));
        }

        let names_no_workflow = self.workflow_id.is_none()
            && self.workflow_revision.is_none()
            && self.workflow_name.is_none()
            && self.workflow_yaml.is_none();
        let workflow = if names_no_workflow && matches!(target, RunTarget::Repository(_)) {
            RunWorkflowSource::RepositoryDefault
        } else {
            resolve_run_workflow_source(
                self.workflow_id,
                self.workflow_revision,
                self.workflow_name,
                self.workflow_yaml,
            )?
        };

        if self.verify_command.len() > MAX_VERIFY_ARGS {
            return Err(ValidationError::Invalid(format!(
                "verify_command exceeds max {MAX_VERIFY_ARGS} arguments"
            )));
        }
        for arg in &self.verify_command {
            if arg.is_empty() || arg.len() > MAX_VERIFY_ARG_BYTES || arg.contains('\0') {
                return Err(ValidationError::Invalid(format!(
                    "verify_command argument must be 1..={MAX_VERIFY_ARG_BYTES} non-NUL bytes"
                )));
            }
        }

        let limits = resolve_limits(self.limits)?;

        Ok(CreateRunRequest {
            workflow,
            target,
            base_commit_sha,
            prompt: self.prompt,
            verify_command: self.verify_command,
            limits,
            llm_provider_ids: self.llm_provider_ids,
            mcp_server_ids: self.mcp_server_ids,
        })
    }
}

fn resolve_limits(dto: Option<RunLimitsApiDto>) -> Result<RunLimits, ValidationError> {
    let defaults = RunLimits::default();
    let Some(overrides) = dto else {
        return Ok(defaults);
    };

    let max_transitions = overrides
        .max_transitions
        .unwrap_or_else(|| defaults.max_transitions());
    let max_agent_invocations = overrides
        .max_agent_invocations
        .unwrap_or_else(|| defaults.max_agent_invocations());
    let max_repair_iterations = overrides
        .max_repair_iterations
        .unwrap_or_else(|| defaults.max_repair_iterations());
    let max_cost_usd = match overrides.max_cost_micros_usd {
        Some(micros) => CostUsd::try_from_micros(micros).map_err(|err| {
            ValidationError::Invalid(format!("limits.max_cost_micros_usd: {err}"))
        })?,
        None => defaults.max_cost_usd(),
    };
    let max_active_seconds = overrides
        .max_active_seconds
        .unwrap_or_else(|| defaults.max_active_seconds());
    let max_wall_clock_seconds = overrides
        .max_wall_clock_seconds
        .unwrap_or_else(|| defaults.max_wall_clock_seconds());

    if max_transitions == 0 || max_transitions > RunLimits::MAX_TRANSITIONS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_transitions must be in 1..={}",
            RunLimits::MAX_TRANSITIONS_CAP
        )));
    }
    if max_agent_invocations == 0 || max_agent_invocations > RunLimits::MAX_AGENT_INVOCATIONS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_agent_invocations must be in 1..={}",
            RunLimits::MAX_AGENT_INVOCATIONS_CAP
        )));
    }
    if max_repair_iterations > RunLimits::MAX_REPAIR_ITERATIONS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_repair_iterations must be in 0..={}",
            RunLimits::MAX_REPAIR_ITERATIONS_CAP
        )));
    }
    if max_cost_usd.is_zero() || max_cost_usd > RunLimits::MAX_COST_USD_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_cost_micros_usd must be in 1..={}",
            RunLimits::MAX_COST_USD_CAP.as_micros()
        )));
    }
    if max_active_seconds == 0 || max_active_seconds > RunLimits::MAX_ACTIVE_SECONDS_CAP {
        return Err(ValidationError::Invalid(format!(
            "limits.max_active_seconds must be in 1..={}",
            RunLimits::MAX_ACTIVE_SECONDS_CAP
        )));
    }
    if max_wall_clock_seconds == 0 || max_wall_clock_seconds > RunLimits::MAX_WALL_CLOCK_SECONDS_CAP
    {
        return Err(ValidationError::Invalid(format!(
            "limits.max_wall_clock_seconds must be in 1..={}",
            RunLimits::MAX_WALL_CLOCK_SECONDS_CAP
        )));
    }

    RunLimits::new(
        max_transitions,
        max_agent_invocations,
        max_repair_iterations,
        max_cost_usd,
        max_active_seconds,
        max_wall_clock_seconds,
    )
    .map_err(|err| ValidationError::Invalid(err.to_string()))
}

/// Request body for `POST /v1/runs/{run_id}/approvals/decision`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum DecideApprovalApiRequest {
    Approve {
        /// Approval whose plan was reviewed, from `GET /v1/runs/{run_id}/plan`.
        approval_id: Uuid,
        /// At most 16384 bytes.
        #[serde(default)]
        #[schema(max_length = 16_384)]
        comment: Option<String>,
    },
    Reject {
        /// Approval whose plan was reviewed, from `GET /v1/runs/{run_id}/plan`.
        approval_id: Uuid,
        /// At most 16384 bytes, not blank.
        #[schema(min_length = 1, max_length = 16_384)]
        feedback: String,
    },
}

impl DecideApprovalApiRequest {
    /// The approval this decision applies to.
    #[must_use]
    pub const fn approval_id(&self) -> ApprovalId {
        match self {
            Self::Approve { approval_id, .. } | Self::Reject { approval_id, .. } => {
                ApprovalId::from_uuid(*approval_id)
            }
        }
    }
}

impl TryFrom<DecideApprovalApiRequest> for ApprovalDecision {
    type Error = ValidationError;

    fn try_from(value: DecideApprovalApiRequest) -> Result<Self, Self::Error> {
        match value {
            DecideApprovalApiRequest::Approve { comment, .. } => {
                if let Some(c) = &comment {
                    reject_nul(c, "comment")?;
                }
                if let Some(ref c) = comment
                    && c.len() > MAX_FEEDBACK_BYTES
                {
                    return Err(ValidationError::Invalid(format!(
                        "comment exceeds max size of {MAX_FEEDBACK_BYTES} bytes"
                    )));
                }
                Ok(Self::Approve { comment })
            }
            DecideApprovalApiRequest::Reject { feedback, .. } => {
                reject_nul(&feedback, "feedback")?;
                if feedback.trim().is_empty() {
                    return Err(ValidationError::Invalid(
                        "feedback must not be empty when rejecting".to_owned(),
                    ));
                }
                if feedback.len() > MAX_FEEDBACK_BYTES {
                    return Err(ValidationError::Invalid(format!(
                        "feedback exceeds max size of {MAX_FEEDBACK_BYTES} bytes"
                    )));
                }
                Ok(Self::Reject { feedback })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DecideApprovalApiRequest, ValidationError, reject_nul};
    use factory_core::model::ApprovalDecision;

    #[test]
    fn nul_bytes_are_rejected_as_validation_errors() {
        assert!(reject_nul("clean", "prompt").is_ok());
        assert_eq!(
            reject_nul("bad\0prompt", "prompt"),
            Err(ValidationError::Invalid(
                "prompt must not contain NUL bytes".to_owned()
            ))
        );
        assert!(matches!(
            ApprovalDecision::try_from(DecideApprovalApiRequest::Reject {
                approval_id: uuid::Uuid::nil(),
                feedback: "bad\0feedback".to_owned(),
            }),
            Err(ValidationError::Invalid(_))
        ));
        assert!(matches!(
            ApprovalDecision::try_from(DecideApprovalApiRequest::Approve {
                approval_id: uuid::Uuid::nil(),
                comment: Some("bad\0comment".to_owned()),
            }),
            Err(ValidationError::Invalid(_))
        ));
    }
}
