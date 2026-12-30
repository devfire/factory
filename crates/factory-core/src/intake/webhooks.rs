//! Webhook delivery tracking, target resolution, and status-reporter context
//! ports (issue #146 Phase 2).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::IntakeStoreError;
use crate::forge::RepositoryGrant;
use crate::identity::AuthContext;
use crate::ids::{IntakeRuleId, RepositoryId, WorkItemId};
use crate::repository::{RepositorySettings, RunAccess};

use super::types::{NewWorkItem, WorkItem};

/// Durable classification recorded in `webhook_deliveries.outcome`.
///
/// `rate_limited` is intentionally NOT a variant: rate-limited deliveries
/// are answered 429 before any record is written (issue #317.2), so they
/// are never persisted; the operator redelivers them manually once the
/// window clears (GitHub does not auto-redeliver, #458).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookOutcome {
    Accepted,
    Deduplicated,
    IgnoredUnregistered,
    IgnoredUnsupportedHost,
    IgnoredUnauthorized,
    IgnoredUnmatched,
    IgnoredBot,
    IgnoredUnsupported,
    CancelledQueued,
    RejectedInvalid,
    IgnoredWorkflowArchived,
}

db_enum!(WebhookOutcome, parse_opt {
    Accepted => "accepted",
    Deduplicated => "deduplicated",
    IgnoredUnregistered => "ignored_unregistered",
    IgnoredUnsupportedHost => "ignored_unsupported_host",
    IgnoredUnauthorized => "ignored_unauthorized",
    IgnoredUnmatched => "ignored_unmatched",
    IgnoredBot => "ignored_bot",
    IgnoredUnsupported => "ignored_unsupported",
    CancelledQueued => "cancelled_queued",
    RejectedInvalid => "rejected_invalid",
    IgnoredWorkflowArchived => "ignored_workflow_archived",
});

impl WebhookOutcome {
    /// Whether redelivery of a delivery previously recorded with this outcome
    /// should be re-evaluated (e.g. after an admin fixes a rule or membership).
    #[must_use]
    pub const fn is_retryable_ignore(self) -> bool {
        matches!(
            self,
            Self::IgnoredUnregistered
                | Self::IgnoredUnsupportedHost
                | Self::IgnoredUnauthorized
                | Self::IgnoredUnmatched
                | Self::IgnoredBot
                | Self::IgnoredUnsupported
                | Self::IgnoredWorkflowArchived
        )
    }
}

/// Repository + forge connection coordinates resolved from a webhook payload.
#[derive(Debug, Clone)]
pub struct WebhookRepoTarget {
    pub tenant_id: Uuid,
    pub repository_id: RepositoryId,
    pub host: String,
    pub installation_id: i64,
    pub forge_repository_id: i64,
    pub owner: String,
    pub name: String,
    pub run_access: RunAccess,
    pub settings: RepositorySettings,
}

impl WebhookRepoTarget {
    #[must_use]
    pub fn grant(&self) -> RepositoryGrant {
        RepositoryGrant {
            host: self.host.clone(),
            installation_id: self.installation_id,
            forge_repository_id: self.forge_repository_id,
            owner: self.owner.clone(),
            name: self.name.clone(),
        }
    }
}

/// Input recorded into `webhook_deliveries` atomically with any work-item write.
#[derive(Debug, Clone)]
pub struct WebhookDeliveryRecord {
    pub source_scope: String,
    pub delivery_id: String,
    pub body_sha256: String,
    pub event_type: String,
    pub outcome: WebhookOutcome,
    pub tenant_id: Option<Uuid>,
}

/// Result of atomic webhook delivery deduplication + work-item mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookIngestOutcome {
    Accepted {
        work_item_id: WorkItemId,
    },
    Deduplicated {
        work_item_id: WorkItemId,
    },
    DuplicateDelivery,
    CancelledQueued {
        count: u64,
    },
    /// The tenant is at the active-item cap. Nothing was recorded (the
    /// delivery row was rolled back), so the caller answers 503 and the
    /// operator redelivers manually once capacity frees up (GitHub does
    /// not auto-redeliver, issues #317.7, #458).
    BacklogFull,
    Ignored(WebhookOutcome),
}

/// Snapshot loaded by the status reporter to render a GitHub issue comment.
#[derive(Debug, Clone)]
pub struct OutboxRenderContext {
    pub work_item: WorkItem,
    pub grant: RepositoryGrant,
    pub change_request_url: Option<String>,
}

/// Persistence port for webhook delivery deduplication, GitHub sender
/// resolution, and status-reporter rendering context.
#[async_trait]
pub trait WebhookDeliveryStore: Send + Sync + 'static {
    /// Looks up the active registered repository matching a GitHub App
    /// installation and immutable forge repository ID.
    async fn find_repository_by_forge_ids(
        &self,
        installation_id: i64,
        forge_repository_id: i64,
    ) -> Result<Option<WebhookRepoTarget>, IntakeStoreError>;

    /// Resolves a GitHub numeric user ID to an active Factory [`AuthContext`]
    /// inside `tenant_id`, requiring an active membership and a non-disabled
    /// account (`local_credentials.disabled_at IS NULL`).
    async fn resolve_github_sender_auth(
        &self,
        tenant_id: Uuid,
        github_user_id: i64,
    ) -> Result<Option<AuthContext>, IntakeStoreError>;

    /// Atomically checks/records `delivery` (deduplicating by both
    /// `(source_scope, delivery_id)` and `(source_scope, body_sha256)`, while
    /// allowing previously `ignored_*` deliveries to be re-evaluated) and, when
    /// `work_item` is `Some`, enqueues the work item + coalesced status outbox
    /// in the SAME transaction. At the tenant active-item cap it returns
    /// [`WebhookIngestOutcome::BacklogFull`] without recording the delivery
    /// (the caller answers 503 so it can be redelivered); when the target
    /// workflow is archived the delivery is recorded as
    /// `ignored_workflow_archived` and returned as [`WebhookIngestOutcome::Ignored`].
    async fn record_webhook_and_enqueue(
        &self,
        delivery: &WebhookDeliveryRecord,
        work_item: Option<&NewWorkItem>,
        now: DateTime<Utc>,
    ) -> Result<WebhookIngestOutcome, IntakeStoreError>;

    /// Atomically checks/records `delivery` and cancels any pre-run active work
    /// item matching `(tenant_id, repository_id, dedup_key)` in the SAME
    /// transaction (e.g. on `issues.unlabeled` or `issues.closed`).
    /// When `rule_ids` is `Some`, only items created by one of those rules
    /// are cancelled, so removing a label cannot cancel an item started by
    /// a mention or assignment for the same issue; `None` cancels any rule.
    #[allow(clippy::too_many_arguments)]
    async fn record_webhook_and_cancel(
        &self,
        delivery: &WebhookDeliveryRecord,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        dedup_key: &str,
        reason: &str,
        rule_ids: Option<&[IntakeRuleId]>,
        now: DateTime<Utc>,
    ) -> Result<WebhookIngestOutcome, IntakeStoreError>;

    /// Loads the work item, repository grant, and linked run's status/PR URL
    /// for rendering a coalesced status notification.
    async fn load_outbox_render_context(
        &self,
        tenant_id: Uuid,
        work_item_id: WorkItemId,
    ) -> Result<Option<OutboxRenderContext>, IntakeStoreError>;
}
