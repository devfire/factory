//! Wire DTOs for inbound webhook endpoints (issue #146 Phase 2).

use factory_core::intake::WebhookOutcome;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Outcome classification returned by inbound webhook endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebhookOutcomeDto {
    Accepted,
    Deduplicated,
    DuplicateDelivery,
    CancelledQueued,
    Pong,
    IgnoredUnregistered,
    IgnoredUnsupportedHost,
    IgnoredUnauthorized,
    IgnoredUnmatched,
    IgnoredBot,
    IgnoredUnsupported,
    RejectedInvalid,
    IgnoredWorkflowArchived,
}

impl From<WebhookOutcome> for WebhookOutcomeDto {
    fn from(value: WebhookOutcome) -> Self {
        match value {
            WebhookOutcome::Accepted => Self::Accepted,
            WebhookOutcome::Deduplicated => Self::Deduplicated,
            WebhookOutcome::IgnoredUnregistered => Self::IgnoredUnregistered,
            WebhookOutcome::IgnoredUnsupportedHost => Self::IgnoredUnsupportedHost,
            WebhookOutcome::IgnoredUnauthorized => Self::IgnoredUnauthorized,
            WebhookOutcome::IgnoredUnmatched => Self::IgnoredUnmatched,
            WebhookOutcome::IgnoredBot => Self::IgnoredBot,
            WebhookOutcome::IgnoredUnsupported => Self::IgnoredUnsupported,
            WebhookOutcome::CancelledQueued => Self::CancelledQueued,
            WebhookOutcome::RejectedInvalid => Self::RejectedInvalid,
            WebhookOutcome::IgnoredWorkflowArchived => Self::IgnoredWorkflowArchived,
        }
    }
}

/// Standard `200 OK` acknowledgement returned by inbound webhook receivers.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WebhookAckResponse {
    pub outcome: WebhookOutcomeDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_item_id: Option<Uuid>,
    pub duplicate: bool,
}

impl WebhookAckResponse {
    #[must_use]
    pub const fn accepted(work_item_id: Uuid) -> Self {
        Self {
            outcome: WebhookOutcomeDto::Accepted,
            work_item_id: Some(work_item_id),
            duplicate: false,
        }
    }

    #[must_use]
    pub const fn deduplicated(work_item_id: Uuid) -> Self {
        Self {
            outcome: WebhookOutcomeDto::Deduplicated,
            work_item_id: Some(work_item_id),
            duplicate: true,
        }
    }

    #[must_use]
    pub const fn duplicate_delivery() -> Self {
        Self {
            outcome: WebhookOutcomeDto::DuplicateDelivery,
            work_item_id: None,
            duplicate: true,
        }
    }

    #[must_use]
    pub const fn simple(outcome: WebhookOutcomeDto) -> Self {
        Self {
            outcome,
            work_item_id: None,
            duplicate: false,
        }
    }
}

/// Subset of GitHub webhook JSON payloads read by the intake pipeline.
/// Unknown GitHub fields are intentionally ignored because GitHub payloads
/// carry hundreds of evolving metadata properties.
#[derive(Debug, Deserialize)]
pub struct GithubWebhookPayload {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub installation: Option<GithubInstallationRef>,
    #[serde(default)]
    pub repository: Option<GithubRepositoryRef>,
    #[serde(default)]
    pub sender: Option<GithubUserRef>,
    #[serde(default)]
    pub issue: Option<GithubIssuePayload>,
    #[serde(default)]
    pub label: Option<GithubLabelRef>,
    #[serde(default)]
    pub assignee: Option<GithubUserRef>,
    #[serde(default)]
    pub comment: Option<GithubCommentPayload>,
}

#[derive(Debug, Deserialize)]
pub struct GithubInstallationRef {
    pub id: i64,
}

#[derive(Debug, Deserialize)]
pub struct GithubRepositoryRef {
    pub id: i64,
    #[serde(default)]
    pub default_branch: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GithubUserRef {
    pub id: i64,
    pub login: String,
    #[serde(rename = "type", default)]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
pub struct GithubLabelRef {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct GithubIssuePayload {
    pub id: i64,
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Present when the issue is actually a pull request.
    #[serde(default)]
    pub pull_request: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct GithubCommentPayload {
    pub id: i64,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub updated_at: Option<String>,
}
