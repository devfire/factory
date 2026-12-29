//! Core work-item domain types, priority ordering, prompt assembly, and
//! validation (issue #146 Phase 1).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{
    IntakeRuleId, IntakeSourceId, RepositoryId, RunId, ScheduleId, WorkItemId, WorkflowId,
};
use crate::model::LimitCeiling;

/// Maximum active (non-terminal) work items permitted per tenant.
pub const MAX_ACTIVE_WORK_ITEMS_PER_TENANT: u64 = 500;
/// Maximum active intake rules permitted per tenant.
pub const MAX_INTAKE_RULES_PER_TENANT: u64 = 200;
/// Maximum active schedules permitted per tenant.
pub const MAX_SCHEDULES_PER_TENANT: u64 = 100;
/// Largest page size returned when listing work items.
pub const MAX_WORK_ITEMS_PAGE: u32 = 200;
/// One above [`MAX_WORK_ITEMS_PAGE`] so a caller asking for `limit + 1` at
/// the maximum public page size can still learn whether another page exists.
pub const MAX_WORK_ITEMS_PAGE_QUERY: u32 = 201;
/// One above the maximum public intake-rule page size (200, the handler
/// validates against `MAX_WORK_ITEMS_LIMIT`), for the same `limit + 1` probe.
pub const MAX_INTAKE_RULES_PAGE_QUERY: u32 = 201;
/// Maximum length of a work item title (bytes).
pub const MAX_WORK_ITEM_TITLE_BYTES: usize = 512;
/// Maximum length of a work item body (bytes).
pub const MAX_WORK_ITEM_BODY_BYTES: usize = 64 * 1024;
/// Maximum length of the rendered run prompt (bytes), matching `POST /v1/runs`.
pub const MAX_WORK_ITEM_PROMPT_BYTES: usize = 64 * 1024;
/// Maximum `verify_command` arguments on a work item or rule.
pub const MAX_VERIFY_COMMAND_ARGS: usize = 64;
/// Maximum byte length of a single `verify_command` argument.
pub const MAX_VERIFY_COMMAND_ARG_BYTES: usize = 1024;

/// Origin source kind of a work item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkSourceKind {
    Manual,
    GithubIssue,
    GithubSecurityAlert,
    Schedule,
    Linear,
    Jira,
    Sentry,
    GenericWebhook,
}

db_enum!(WorkSourceKind, parse_opt {
    Manual => "manual",
    GithubIssue => "github_issue",
    GithubSecurityAlert => "github_security_alert",
    Schedule => "schedule",
    Linear => "linear",
    Jira => "jira",
    Sentry => "sentry",
    GenericWebhook => "generic_webhook",
});

/// Lifecycle state of a [`WorkItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemStatus {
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

db_enum!(WorkItemStatus, parse_opt {
    PendingTriage => "pending_triage",
    Triaging => "triaging",
    Queued => "queued",
    Running => "running",
    WaitingApproval => "waiting_approval",
    Succeeded => "succeeded",
    Failed => "failed",
    TimedOut => "timed_out",
    Cancelled => "cancelled",
    Declined => "declined",
});

impl WorkItemStatus {
    /// Active statuses: the single source for every SQL status list over
    /// `work_items` (dedup index predicate, enqueue caps, retry guard).
    pub const ACTIVE: [Self; 5] = [
        Self::PendingTriage,
        Self::Triaging,
        Self::Queued,
        Self::Running,
        Self::WaitingApproval,
    ];
    /// Cancellable statuses: the single source for every SQL cancel list.
    pub const CANCELLABLE: [Self; 3] = [Self::PendingTriage, Self::Triaging, Self::Queued];

    /// Whether this item holds an active slot in the deduplication index.
    #[must_use]
    pub const fn is_active(self) -> bool {
        match self {
            Self::PendingTriage
            | Self::Triaging
            | Self::Queued
            | Self::Running
            | Self::WaitingApproval => true,
            Self::Succeeded | Self::Failed | Self::TimedOut | Self::Cancelled | Self::Declined => {
                false
            }
        }
    }

    /// Whether the item can be retried by an authorized caller.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        match self {
            Self::Failed | Self::TimedOut | Self::Cancelled => true,
            Self::PendingTriage
            | Self::Triaging
            | Self::Queued
            | Self::Running
            | Self::WaitingApproval
            | Self::Succeeded
            | Self::Declined => false,
        }
    }

    /// Whether the item can be cancelled by an authorized caller before a run starts.
    #[must_use]
    pub const fn is_cancellable(self) -> bool {
        match self {
            Self::PendingTriage | Self::Triaging | Self::Queued => true,
            Self::Running
            | Self::WaitingApproval
            | Self::Succeeded
            | Self::Failed
            | Self::TimedOut
            | Self::Cancelled
            | Self::Declined => false,
        }
    }
}

/// Closed backlog priority tier mapped to a sortable integer score.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkPriority {
    Low,
    #[default]
    Normal,
    High,
    Urgent,
}

impl WorkPriority {
    #[must_use]
    pub const fn as_score(self) -> i16 {
        match self {
            Self::Low => 25,
            Self::Normal => 50,
            Self::High => 75,
            Self::Urgent => 100,
        }
    }

    #[must_use]
    pub const fn from_score(score: i16) -> Option<Self> {
        match score {
            25 => Some(Self::Low),
            50 => Some(Self::Normal),
            75 => Some(Self::High),
            100 => Some(Self::Urgent),
            _ => None,
        }
    }
}

/// Who initiated a work item (human user vs. admin-configured system automation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkItemCreator {
    User {
        user_id: Uuid,
        login: String,
    },
    System {
        label: String,
        /// Optional rule/schedule owner blocked from self-approving runs.
        sod_blocked_user_id: Option<Uuid>,
    },
}

impl WorkItemCreator {
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::User { .. } => "user",
            Self::System { .. } => "system",
        }
    }

    #[must_use]
    pub const fn user_id(&self) -> Option<Uuid> {
        match self {
            Self::User { user_id, .. } => Some(*user_id),
            Self::System { .. } => None,
        }
    }

    #[must_use]
    pub fn login(&self) -> &str {
        match self {
            Self::User { login, .. } => login,
            Self::System { label, .. } => label,
        }
    }

    #[must_use]
    pub const fn sod_blocked_user_id(&self) -> Option<Uuid> {
        match self {
            Self::User { user_id, .. } => Some(*user_id),
            Self::System {
                sod_blocked_user_id,
                ..
            } => *sod_blocked_user_id,
        }
    }
}

/// External work-item origin carried onto a dispatched [`WorkflowRun`] and
/// [`HarnessRequest`](crate::model::HarnessRequest) for template expansion and
/// change-request linking (`Closes #<n>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunWorkOrigin {
    pub work_item_id: WorkItemId,
    pub source_kind: WorkSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_issue_number: Option<u64>,
    pub title: String,
    pub same_repository_issue: bool,
}

/// Durable work item in a tenant's backlog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkItem {
    pub id: WorkItemId,
    pub tenant_id: Uuid,
    pub repository_id: RepositoryId,
    pub rule_id: Option<IntakeRuleId>,
    pub schedule_id: Option<ScheduleId>,
    pub source_id: Option<IntakeSourceId>,
    pub source_kind: WorkSourceKind,
    pub external_dedup_key: Option<String>,
    pub external_id: Option<String>,
    pub external_url: Option<String>,
    pub external_issue_number: Option<u64>,
    pub trigger_comment_id: Option<i64>,
    pub status_comment_id: Option<i64>,
    pub title: String,
    pub body: String,
    pub prompt: String,
    pub target_ref: String,
    pub workflow_id: WorkflowId,
    pub verify_command: Vec<String>,
    pub limits: LimitCeiling,
    pub priority: WorkPriority,
    pub status: WorkItemStatus,
    pub triage_required: bool,
    pub triage_passed: bool,
    pub status_detail: Option<String>,
    pub decline_reason: Option<String>,
    pub triage_result_json: Option<serde_json::Value>,
    pub creator: WorkItemCreator,
    pub run_id: Option<RunId>,
    pub dispatch_attempts: u32,
    pub dispatch_error_count: u32,
    pub next_dispatch_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl WorkItem {
    /// Builds the [`RunWorkOrigin`] persisted onto runs dispatched from this item.
    #[must_use]
    pub fn to_run_origin(&self) -> RunWorkOrigin {
        RunWorkOrigin {
            work_item_id: self.id,
            source_kind: self.source_kind,
            external_url: self.external_url.clone(),
            external_issue_number: self.external_issue_number,
            title: self.title.clone(),
            same_repository_issue: self.source_kind == WorkSourceKind::GithubIssue
                && self.external_issue_number.is_some(),
        }
    }
}

/// Input required to enqueue a new work item.
#[derive(Debug, Clone)]
pub struct NewWorkItem {
    pub tenant_id: Uuid,
    pub repository_id: RepositoryId,
    pub rule_id: Option<IntakeRuleId>,
    pub schedule_id: Option<ScheduleId>,
    pub source_id: Option<IntakeSourceId>,
    pub source_kind: WorkSourceKind,
    pub external_dedup_key: Option<String>,
    pub external_id: Option<String>,
    pub external_url: Option<String>,
    pub external_issue_number: Option<u64>,
    pub trigger_comment_id: Option<i64>,
    pub title: String,
    pub body: String,
    pub prompt: String,
    pub target_ref: String,
    pub workflow_id: WorkflowId,
    pub verify_command: Vec<String>,
    pub limits: LimitCeiling,
    pub priority: WorkPriority,
    pub initial_status: WorkItemStatus,
    pub triage_required: bool,
    pub creator: WorkItemCreator,
}

/// Result of deduplicated work-item enqueue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued(Box<WorkItem>),
    Deduplicated(WorkItemId),
    /// The tenant is at the active-item cap; no item was created.
    BacklogFull,
}

/// Keyset cursor for work-item lists ordered by `priority DESC,
/// created_at ASC, id ASC`: the sort key and id of the last row of the
/// previous page. `priority` carries the sortable score
/// ([`WorkPriority::as_score`]) so the store can compare it directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkItemListCursor {
    pub priority: i16,
    pub created_at: DateTime<Utc>,
    pub id: WorkItemId,
}

/// Filter parameters for listing tenant work items.
#[derive(Debug, Clone, Default)]
pub struct WorkItemFilter {
    /// Statuses to include; empty means every status.
    pub statuses: Vec<WorkItemStatus>,
    pub repository_id: Option<RepositoryId>,
    pub priority: Option<WorkPriority>,
    pub limit: u32,
    /// Keyset cursor of the last row of the previous page (`None` for the
    /// first page); rows removed between pages cannot shift the window.
    pub after: Option<WorkItemListCursor>,
}

/// Editable fields on an existing work item (`PATCH /v1/work-items/{id}`).
#[derive(Debug, Clone, Default)]
pub struct WorkItemPatch {
    pub priority: Option<WorkPriority>,
}

/// Candidate selected by the lock-free backlog scan before resolving its git ref.
#[derive(Debug, Clone)]
pub struct DispatchCandidate {
    pub work_item_id: WorkItemId,
    pub tenant_id: Uuid,
    pub repository_id: RepositoryId,
    pub target_ref: String,
    pub dispatch_error_count: u32,
}

/// Result of attempting to dispatch a candidate into a workflow run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    Dispatched(RunId),
    /// Repository reached `max_concurrent_runs` before the transaction locked it.
    AtCapacity,
    /// Work item was concurrently cancelled, updated, or dispatched by another replica.
    Skipped,
    /// Work item failed permanently during dispatch (e.g., revoked authorization).
    FailedPermanent {
        reason: String,
    },
}

/// Claimed coalesced outbox row handed to the status reporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedOutboxItem {
    pub work_item_id: WorkItemId,
    pub tenant_id: Uuid,
    pub generation: i64,
    pub claim_token: Uuid,
    pub attempts: u32,
}

#[cfg(test)]
mod tests {
    use super::WorkItemStatus;

    const ALL: [WorkItemStatus; 10] = [
        WorkItemStatus::PendingTriage,
        WorkItemStatus::Triaging,
        WorkItemStatus::Queued,
        WorkItemStatus::Running,
        WorkItemStatus::WaitingApproval,
        WorkItemStatus::Succeeded,
        WorkItemStatus::Failed,
        WorkItemStatus::TimedOut,
        WorkItemStatus::Cancelled,
        WorkItemStatus::Declined,
    ];

    #[test]
    fn status_lists_match_predicates() {
        for status in ALL {
            assert_eq!(
                WorkItemStatus::ACTIVE.contains(&status),
                status.is_active(),
                "{status:?}"
            );
            assert_eq!(
                WorkItemStatus::CANCELLABLE.contains(&status),
                status.is_cancellable(),
                "{status:?}"
            );
        }
    }
}
