//! Intake rule domain types (issue #146).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{IntakeRuleId, IntakeSourceId, RepositoryId, WorkflowId};
use crate::model::{LimitCeiling, LimitCeilingPatch};

use super::types::WorkPriority;

/// Keyset cursor for intake-rule lists ordered by `created_at DESC, id DESC`:
/// the sort key and id of the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntakeRuleListCursor {
    pub created_at: DateTime<Utc>,
    pub id: IntakeRuleId,
}

/// Trigger category for an [`IntakeRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    GithubIssueLabeled,
    GithubIssueAssigned,
    GithubIssueCommentMention,
    GithubSecurityAlert,
    ExternalSource,
}

db_enum!(TriggerKind, parse_opt {
    GithubIssueLabeled => "github_issue_labeled",
    GithubIssueAssigned => "github_issue_assigned",
    GithubIssueCommentMention => "github_issue_comment_mention",
    GithubSecurityAlert => "github_security_alert",
    ExternalSource => "external_source",
});

/// Typed filter coupled to a [`TriggerKind`] so illegal combinations (such as
/// a label filter on a security alert rule) are unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerFilter {
    GithubIssueLabeled {
        label: String,
    },
    GithubIssueAssigned {
        /// Optional GitHub login to match; `None` matches any authorized assignee.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assignee: Option<String>,
    },
    GithubIssueCommentMention {
        /// Optional override handle; defaults to `@<app_slug>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mention_handle: Option<String>,
    },
    GithubSecurityAlert {
        /// Optional alert categories (`dependabot`, `code_scanning`, `secret_scanning`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alert_types: Vec<String>,
    },
    ExternalSource {
        source_id: IntakeSourceId,
    },
}

impl TriggerFilter {
    /// Returns the [`TriggerKind`] that owns this filter variant.
    #[must_use]
    pub const fn trigger_kind(&self) -> TriggerKind {
        match self {
            Self::GithubIssueLabeled { .. } => TriggerKind::GithubIssueLabeled,
            Self::GithubIssueAssigned { .. } => TriggerKind::GithubIssueAssigned,
            Self::GithubIssueCommentMention { .. } => TriggerKind::GithubIssueCommentMention,
            Self::GithubSecurityAlert { .. } => TriggerKind::GithubSecurityAlert,
            Self::ExternalSource { .. } => TriggerKind::ExternalSource,
        }
    }
}

/// Durable tenant rule mapping an external trigger to a repository work item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeRule {
    pub id: IntakeRuleId,
    pub tenant_id: Uuid,
    pub repository_id: RepositoryId,
    pub name: String,
    pub enabled: bool,
    pub filter: TriggerFilter,
    pub workflow_id: WorkflowId,
    pub target_ref: String,
    pub priority: WorkPriority,
    pub prompt_template: String,
    pub verify_command: Vec<String>,
    pub limits: LimitCeiling,
    pub triage_config_json: serde_json::Value,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Input to create an [`IntakeRule`].
#[derive(Debug, Clone)]
pub struct NewIntakeRule {
    pub repository_id: RepositoryId,
    pub name: String,
    pub enabled: bool,
    pub filter: TriggerFilter,
    pub workflow_id: WorkflowId,
    pub target_ref: String,
    pub priority: WorkPriority,
    pub prompt_template: String,
    pub verify_command: Vec<String>,
    pub limits: LimitCeiling,
    pub triage_config_json: serde_json::Value,
}

/// Patch applied atomically to an existing [`IntakeRule`].
#[derive(Debug, Clone, Default)]
pub struct IntakeRulePatch {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub filter: Option<TriggerFilter>,
    pub workflow_id: Option<WorkflowId>,
    pub target_ref: Option<String>,
    pub priority: Option<WorkPriority>,
    pub prompt_template: Option<String>,
    pub verify_command: Option<Vec<String>>,
    pub limits: Option<LimitCeilingPatch>,
    pub triage_config_json: Option<serde_json::Value>,
}
