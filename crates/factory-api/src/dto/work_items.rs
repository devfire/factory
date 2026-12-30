//! Wire DTOs for `/v1/work-items` (issue #146 Phase 1).

use chrono::{DateTime, Utc};
use factory_core::intake::{
    MAX_WORK_ITEM_BODY_BYTES, MAX_WORK_ITEM_TITLE_BYTES, MAX_WORK_ITEMS_PAGE, WorkItem,
    WorkItemPatch, WorkItemStatus, WorkPriority, WorkSourceKind,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{RunLimitsApiDto, ValidationError, reject_nul, schema};

/// Default page size for listing work items or intake rules.
pub const DEFAULT_WORK_ITEMS_LIMIT: u32 = 50;
/// Maximum page size for listing work items or intake rules.
pub const MAX_WORK_ITEMS_LIMIT: u32 = MAX_WORK_ITEMS_PAGE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkSourceKindDto {
    Manual,
    GithubIssue,
    GithubSecurityAlert,
    Schedule,
    Linear,
    Jira,
    Sentry,
    GenericWebhook,
}

impl From<WorkSourceKind> for WorkSourceKindDto {
    fn from(kind: WorkSourceKind) -> Self {
        match kind {
            WorkSourceKind::Manual => Self::Manual,
            WorkSourceKind::GithubIssue => Self::GithubIssue,
            WorkSourceKind::GithubSecurityAlert => Self::GithubSecurityAlert,
            WorkSourceKind::Schedule => Self::Schedule,
            WorkSourceKind::Linear => Self::Linear,
            WorkSourceKind::Jira => Self::Jira,
            WorkSourceKind::Sentry => Self::Sentry,
            WorkSourceKind::GenericWebhook => Self::GenericWebhook,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemStatusDto {
    PendingTriage,
    Triaging,
    Queued,
    Running,
    WaitingApproval,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    Declined,
}

impl From<WorkItemStatus> for WorkItemStatusDto {
    fn from(status: WorkItemStatus) -> Self {
        match status {
            WorkItemStatus::PendingTriage => Self::PendingTriage,
            WorkItemStatus::Triaging => Self::Triaging,
            WorkItemStatus::Queued => Self::Queued,
            WorkItemStatus::Running => Self::Running,
            WorkItemStatus::WaitingApproval => Self::WaitingApproval,
            WorkItemStatus::Succeeded => Self::Succeeded,
            WorkItemStatus::Failed => Self::Failed,
            WorkItemStatus::TimedOut => Self::TimedOut,
            WorkItemStatus::Cancelled => Self::Cancelled,
            WorkItemStatus::Declined => Self::Declined,
        }
    }
}

impl From<WorkItemStatusDto> for WorkItemStatus {
    fn from(dto: WorkItemStatusDto) -> Self {
        match dto {
            WorkItemStatusDto::PendingTriage => Self::PendingTriage,
            WorkItemStatusDto::Triaging => Self::Triaging,
            WorkItemStatusDto::Queued => Self::Queued,
            WorkItemStatusDto::Running => Self::Running,
            WorkItemStatusDto::WaitingApproval => Self::WaitingApproval,
            WorkItemStatusDto::Succeeded => Self::Succeeded,
            WorkItemStatusDto::Failed => Self::Failed,
            WorkItemStatusDto::TimedOut => Self::TimedOut,
            WorkItemStatusDto::Cancelled => Self::Cancelled,
            WorkItemStatusDto::Declined => Self::Declined,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkPriorityDto {
    Low,
    #[default]
    Normal,
    High,
    Urgent,
}

impl From<WorkPriority> for WorkPriorityDto {
    fn from(priority: WorkPriority) -> Self {
        match priority {
            WorkPriority::Low => Self::Low,
            WorkPriority::Normal => Self::Normal,
            WorkPriority::High => Self::High,
            WorkPriority::Urgent => Self::Urgent,
        }
    }
}

impl From<WorkPriorityDto> for WorkPriority {
    fn from(dto: WorkPriorityDto) -> Self {
        match dto {
            WorkPriorityDto::Low => Self::Low,
            WorkPriorityDto::Normal => Self::Normal,
            WorkPriorityDto::High => Self::High,
            WorkPriorityDto::Urgent => Self::Urgent,
        }
    }
}

pub(crate) fn default_target_ref() -> String {
    "HEAD".to_owned()
}

/// Request body for `POST /v1/work-items`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkItemRequest {
    pub repository_id: Uuid,
    #[schema(min_length = 1, max_length = 512)]
    pub title: String,
    #[serde(default)]
    #[schema(max_length = 65_536)]
    pub body: String,
    /// Optional explicit run prompt; when omitted, rendered from `title` and `body`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 65_536)]
    pub prompt: Option<String>,
    /// Git ref resolved at dispatch time (`HEAD`, branch/tag, `refs/heads/...`).
    #[serde(default = "default_target_ref")]
    #[schema(min_length = 1, max_length = 255)]
    pub target_ref: String,
    /// Saved workflow UUID to execute when dispatched.
    pub workflow_id: Uuid,
    #[serde(default)]
    #[schema(schema_with = schema::verify_command)]
    pub verify_command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RunLimitsApiDto>,
    #[serde(default)]
    pub priority: WorkPriorityDto,
    /// Optional caller-defined deduplication key within the repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 255)]
    pub external_dedup_key: Option<String>,
}

/// Request body for `PATCH /v1/work-items/{work_item_id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateWorkItemRequest {
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = WorkPriorityDto)]
    pub priority: Option<WorkPriorityDto>,
}

impl UpdateWorkItemRequest {
    #[must_use]
    pub fn into_patch(self) -> WorkItemPatch {
        WorkItemPatch {
            priority: self.priority.map(WorkPriority::from),
        }
    }
}

/// A backlog work item.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkItemResponse {
    pub id: Uuid,
    pub repository_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    pub source_kind: WorkSourceKindDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_issue_number: Option<u64>,
    pub title: String,
    pub body: String,
    pub prompt: String,
    pub target_ref: String,
    pub workflow_id: Uuid,
    pub priority: WorkPriorityDto,
    pub status: WorkItemStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decline_reason: Option<String>,
    pub requested_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<Uuid>,
    pub dispatch_attempts: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<WorkItem> for WorkItemResponse {
    fn from(item: WorkItem) -> Self {
        Self {
            id: item.id.as_uuid(),
            repository_id: item.repository_id.as_uuid(),
            rule_id: item.rule_id.map(|id| id.as_uuid()),
            schedule_id: item.schedule_id.map(|id| id.as_uuid()),
            source_id: item.source_id.map(|id| id.as_uuid()),
            source_kind: item.source_kind.into(),
            external_dedup_key: item.external_dedup_key,
            external_url: item.external_url,
            external_issue_number: item.external_issue_number,
            title: item.title,
            body: item.body,
            prompt: item.prompt,
            target_ref: item.target_ref,
            workflow_id: item.workflow_id.as_uuid(),
            priority: item.priority.into(),
            status: item.status.into(),
            status_detail: item.status_detail,
            decline_reason: item.decline_reason,
            requested_by: item.creator.login().to_owned(),
            run_id: item.run_id.map(|id| id.as_uuid()),
            dispatch_attempts: item.dispatch_attempts,
            created_at: item.created_at,
            updated_at: item.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkItemListResponse {
    pub work_items: Vec<WorkItemResponse>,
    pub next_cursor: Option<String>,
}

/// Validates title and body bounds for manual work item submission.
pub(crate) fn validate_work_item_text(title: &str, body: &str) -> Result<(), ValidationError> {
    reject_nul(title, "title")?;
    reject_nul(body, "body")?;
    if title.trim().is_empty()
        || title.len() > MAX_WORK_ITEM_TITLE_BYTES
        || title.chars().any(char::is_control)
    {
        return Err(ValidationError::Invalid(format!(
            "title must be 1..={MAX_WORK_ITEM_TITLE_BYTES} printable bytes"
        )));
    }
    if body.len() > MAX_WORK_ITEM_BODY_BYTES {
        return Err(ValidationError::Invalid(format!(
            "body exceeds max size of {MAX_WORK_ITEM_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}
