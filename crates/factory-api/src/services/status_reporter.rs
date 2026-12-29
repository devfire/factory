//! Background coalesced status-reporting loop (issue #146 Phase 2).
//!
//! Claims due rows from `intake_status_outbox` with a 60s database-clock lease,
//! renders a neutralized Markdown status comment containing
//! `<!-- factory:work-item:{id} -->`, upserts it on the source GitHub issue,
//! and completes the claimed generation (keeping the row pending if a newer
//! generation arrived while the outbound HTTP call was in flight).

use std::sync::Arc;
use std::time::Duration;

use factory_core::events::{ChangeEvent, ChangeSubscription, idle_delay, next_wake};
use factory_core::forge::{ForgeIssueApi, neutralize_forge_text, truncate_chars};
use factory_core::intake::{
    ClaimedOutboxItem, OutboxRenderContext, StatusOutboxStore, WebhookDeliveryStore,
    WorkItemStatus, WorkSourceKind,
};
use factory_core::model::RetryPolicy;
use factory_core::ports::Clock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

/// Bounds how long a retry scheduled by another replica, or a missed
/// notification, can wait. New updates arrive as events; retries and expired
/// claims are slept for.
const FALLBACK_INTERVAL: Duration = Duration::from_secs(60);
const MIN_IDLE: Duration = Duration::from_millis(500);
const LEASE_TTL: Duration = Duration::from_secs(60);
const BATCH_LIMIT: u32 = 20;
const MAX_ATTEMPTS: u32 = 10;
/// Shared jittered backoff (core `RetryPolicy`) for outbox delivery retries.
const BACKOFF_POLICY: RetryPolicy = RetryPolicy {
    max_attempts: MAX_ATTEMPTS,
    initial_interval: Duration::from_secs(5),
    max_interval: Duration::from_secs(600),
    backoff_multiplier: 2.0,
};

/// Background reporter posting coalesced work-item status updates to GitHub.
#[derive(Clone)]
pub struct StatusReporter {
    outbox: Arc<dyn StatusOutboxStore>,
    webhooks: Arc<dyn WebhookDeliveryStore>,
    forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    public_base_url: Option<Url>,
    clock: Arc<dyn Clock>,
}

impl StatusReporter {
    #[must_use]
    pub fn new(
        outbox: Arc<dyn StatusOutboxStore>,
        webhooks: Arc<dyn WebhookDeliveryStore>,
        forge_issues: Option<Arc<dyn ForgeIssueApi>>,
        public_base_url: Option<Url>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            outbox,
            webhooks,
            forge_issues,
            public_base_url,
            clock,
        }
    }

    /// Runs the status-reporting loop until `cancel` fires, delivering as
    /// soon as `changes` reports a work-item change.
    pub async fn run_until_cancelled(
        self,
        mut changes: ChangeSubscription,
        cancel: CancellationToken,
    ) {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            match self.tick_once(&cancel).await {
                // A full batch may have left more due.
                Ok(count) if u32::try_from(count).is_ok_and(|n| n >= BATCH_LIMIT) => continue,
                Ok(_) => {}
                Err(err) => warn!(error = %err, "status reporter tick failed"),
            }
            let delay = idle_delay(self.next_due().await, MIN_IDLE, FALLBACK_INTERVAL);
            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(delay) => {}
                () = next_wake(Some(&mut changes), queues_update) => {}
            }
        }
    }

    async fn next_due(&self) -> Option<Duration> {
        // Without a forge nothing is ever claimed, so due rows stay due.
        self.forge_issues.as_ref()?;
        self.outbox.next_outbox_due().await.unwrap_or_else(|err| {
            warn!(error = %err, "status reporter next-due lookup failed");
            None
        })
    }

    /// Processes up to [`BATCH_LIMIT`] due outbox items once (useful in tests).
    ///
    /// # Errors
    ///
    /// Returns store errors from claiming due outbox rows.
    pub async fn tick_once(
        &self,
        cancel: &CancellationToken,
    ) -> Result<usize, factory_core::error::StoreError> {
        let Some(forge_issues) = &self.forge_issues else {
            return Ok(0);
        };
        let claimed = self.outbox.claim_due_outbox(LEASE_TTL, BATCH_LIMIT).await?;
        let count = claimed.len();
        for item in claimed {
            // Stop between items on shutdown so a batch cannot delay exit
            // by a GitHub call per item; unclaimed rows keep their lease and
            // are reclaimed after expiry.
            if cancel.is_cancelled() {
                break;
            }
            self.deliver_one(forge_issues.as_ref(), &item).await;
        }
        Ok(count)
    }

    async fn deliver_one(&self, forge_issues: &dyn ForgeIssueApi, item: &ClaimedOutboxItem) {
        let now = self.clock.now();
        let ctx = match self
            .webhooks
            .load_outbox_render_context(item.tenant_id, item.work_item_id)
            .await
        {
            Ok(Some(ctx)) => ctx,
            Ok(None) => {
                if let Err(err) = self
                    .outbox
                    .mark_delivered(
                        item.work_item_id,
                        item.claim_token,
                        item.generation,
                        None,
                        now,
                    )
                    .await
                {
                    warn!(work_item_id = %item.work_item_id, error = %err, "failed to clear missing outbox item");
                }
                return;
            }
            Err(err) => {
                warn!(work_item_id = %item.work_item_id, error = %err, "failed to load outbox context");
                return;
            }
        };

        // Items without a GitHub issue target do not retry; mark delivered immediately.
        let (WorkSourceKind::GithubIssue, Some(issue_number)) = (
            ctx.work_item.source_kind,
            ctx.work_item.external_issue_number,
        ) else {
            self.clear_non_deliverable(item, now).await;
            return;
        };

        let body = render_status_comment(&ctx, self.public_base_url.as_ref());
        match forge_issues
            .upsert_issue_comment(
                &ctx.grant,
                issue_number,
                ctx.work_item.id,
                ctx.work_item.status_comment_id,
                &body,
            )
            .await
        {
            Ok(comment_id) => {
                let finished_at = self.clock.now();
                if let Err(err) = self
                    .outbox
                    .mark_delivered(
                        item.work_item_id,
                        item.claim_token,
                        item.generation,
                        Some(comment_id),
                        finished_at,
                    )
                    .await
                {
                    warn!(work_item_id = %item.work_item_id, error = %err, "failed to mark outbox delivered");
                } else {
                    debug!(work_item_id = %item.work_item_id, comment_id, "updated GitHub status comment");
                }
            }
            Err(err) => {
                self.handle_delivery_error(item, &err).await;
            }
        }
    }

    async fn clear_non_deliverable(
        &self,
        item: &ClaimedOutboxItem,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        if let Err(err) = self
            .outbox
            .mark_delivered(
                item.work_item_id,
                item.claim_token,
                item.generation,
                None,
                now,
            )
            .await
        {
            warn!(work_item_id = %item.work_item_id, error = %err, "failed to clear non-deliverable outbox item");
        }
    }

    async fn handle_delivery_error(
        &self,
        item: &ClaimedOutboxItem,
        err: &factory_core::forge::ForgeError,
    ) {
        let finished_at = self.clock.now();
        let msg = err.to_string();
        if !err.is_transient() || item.attempts >= MAX_ATTEMPTS {
            if let Err(store_err) = self
                .outbox
                .mark_dead_letter(
                    item.work_item_id,
                    item.claim_token,
                    item.generation,
                    &msg,
                    finished_at,
                )
                .await
            {
                warn!(work_item_id = %item.work_item_id, error = %store_err, "failed to mark outbox dead-letter");
            }
            return;
        }
        let delay = BACKOFF_POLICY.next_delay(item.attempts);
        let next_at = finished_at
            + chrono::Duration::from_std(delay).unwrap_or(chrono::Duration::seconds(30));
        if let Err(store_err) = self
            .outbox
            .reschedule_retry(
                item.work_item_id,
                item.claim_token,
                item.generation,
                next_at,
                &msg,
                finished_at,
            )
            .await
        {
            warn!(work_item_id = %item.work_item_id, error = %store_err, "failed to reschedule outbox retry");
        }
    }
}

/// Whether a change may have queued a status update.
fn queues_update(event: &ChangeEvent) -> bool {
    match event {
        ChangeEvent::WorkItem { .. } | ChangeEvent::Resync => true,
        ChangeEvent::Run { .. }
        | ChangeEvent::Workflow { .. }
        | ChangeEvent::Resource { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::CapacityFreed
        | ChangeEvent::TaskOutput { .. } => false,
    }
}

/// Renders the single neutralized Markdown status comment posted onto a source
/// GitHub issue. Always embeds `<!-- factory:work-item:{id} -->`.
#[must_use]
pub fn render_status_comment(ctx: &OutboxRenderContext, public_base_url: Option<&Url>) -> String {
    let item = &ctx.work_item;
    let status_label = match item.status {
        WorkItemStatus::PendingTriage => "Pending triage",
        WorkItemStatus::Triaging => "Triaging",
        WorkItemStatus::Declined => "Declined",
        WorkItemStatus::Queued => "Queued",
        WorkItemStatus::Running => "Running",
        WorkItemStatus::WaitingApproval => "Waiting for approval",
        WorkItemStatus::Succeeded => "Succeeded",
        WorkItemStatus::Failed => "Failed",
        WorkItemStatus::TimedOut => "Timed out",
        WorkItemStatus::Cancelled => "Cancelled",
    };

    let mut lines = vec![
        format!("<!-- factory:work-item:{} -->", item.id),
        format!("### Factory Status: {status_label}"),
        String::new(),
    ];
    if let Some(run_id) = item.run_id {
        if let Some(base) = public_base_url {
            let trimmed = base.as_str().trim_end_matches('/');
            lines.push(format!(
                "- **Run**: [`{run_id}`]({trimmed}/ui/runs/{run_id})"
            ));
        } else {
            lines.push(format!("- **Run**: `{run_id}`"));
        }
    }
    if let Some(pr_url) = ctx
        .change_request_url
        .as_deref()
        .filter(|u| Url::parse(u).is_ok_and(|p| p.scheme() == "https"))
    {
        lines.push(format!("- **Pull Request**: {pr_url}"));
    }
    if item.status == WorkItemStatus::WaitingApproval {
        lines.push(
            "- **Action needed**: Plan approval is required in Factory before changes are applied."
                .to_owned(),
        );
    }
    if let Some(reason) = item
        .decline_reason
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let safe = truncate_chars(&neutralize_forge_text(reason), 500);
        lines.push(format!("- **Reason**: {safe}"));
    } else if let Some(failure) = match item.status {
        WorkItemStatus::Failed => Some("The run failed. Details are available in Factory."),
        WorkItemStatus::TimedOut => Some("The run timed out. Details are available in Factory."),
        WorkItemStatus::Cancelled => Some("The work item was cancelled."),
        WorkItemStatus::PendingTriage
        | WorkItemStatus::Triaging
        | WorkItemStatus::Declined
        | WorkItemStatus::Queued
        | WorkItemStatus::Running
        | WorkItemStatus::WaitingApproval
        | WorkItemStatus::Succeeded => None,
    } {
        // `status_detail` is deliberately never rendered: it may contain
        // run output (e.g. the tail of a failed step's stderr) that is
        // only visible to tenant members, while this comment is posted
        // wherever the source issue is visible.
        lines.push(format!("- **Detail**: {failure}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::forge::RepositoryGrant;
    use factory_core::ids::{RepositoryId, RunId, WorkItemId, WorkflowId};
    use factory_core::intake::{WorkItem, WorkItemCreator, WorkPriority};
    use factory_core::model::LimitCeiling;
    use uuid::Uuid;

    #[test]
    fn failed_comment_omits_run_output() {
        let run_id = RunId::from_uuid(Uuid::from_u128(7));
        let ctx = OutboxRenderContext {
            work_item: WorkItem {
                id: WorkItemId::from_uuid(Uuid::from_u128(3)),
                tenant_id: Uuid::from_u128(1),
                repository_id: RepositoryId::from_uuid(Uuid::from_u128(2)),
                rule_id: None,
                schedule_id: None,
                source_id: None,
                source_kind: WorkSourceKind::GithubIssue,
                external_dedup_key: None,
                external_id: None,
                external_url: None,
                external_issue_number: Some(9),
                trigger_comment_id: None,
                status_comment_id: None,
                title: "Fix parser".to_owned(),
                body: String::new(),
                prompt: "Fix parser".to_owned(),
                target_ref: "main".to_owned(),
                workflow_id: WorkflowId::from_uuid(Uuid::from_u128(4)),
                verify_command: Vec::new(),
                limits: LimitCeiling::default(),
                priority: WorkPriority::Normal,
                status: WorkItemStatus::Failed,
                triage_required: false,
                triage_passed: true,
                status_detail: Some(
                    "step `verify` exited with code 1: internal-db-42 connection refused"
                        .to_owned(),
                ),
                decline_reason: None,
                triage_result_json: None,
                creator: WorkItemCreator::User {
                    user_id: Uuid::from_u128(5),
                    login: "alice".to_owned(),
                },
                run_id: Some(run_id),
                dispatch_attempts: 0,
                dispatch_error_count: 0,
                next_dispatch_at: chrono::Utc::now(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            },
            grant: RepositoryGrant {
                host: "github.com".to_owned(),
                installation_id: 1,
                forge_repository_id: 2,
                owner: "acme".to_owned(),
                name: "widget".to_owned(),
            },
            change_request_url: None,
        };
        let base = Url::parse("https://factory.example.com").unwrap();
        let comment = render_status_comment(&ctx, Some(&base));
        assert!(!comment.contains("internal-db-42"));
        assert!(!comment.contains("connection refused"));
        assert!(comment.contains("The run failed."));
        assert!(comment.contains(&format!("/ui/runs/{run_id}")));
    }
}
