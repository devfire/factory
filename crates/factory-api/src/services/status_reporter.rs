//! Background coalesced status-reporting loop (issue #146 Phase 2).
//!
//! Claims due rows from `intake_status_outbox` with a 60s database-clock lease,
//! renders a neutralized Markdown status comment containing
//! `<!-- factory:work-item:{id} -->`, upserts it on the source GitHub issue,
//! and completes the claimed generation (keeping the row pending if a newer
//! generation arrived while the outbound HTTP call was in flight).

use std::sync::Arc;
use std::time::Duration;

use factory_core::forge::{ForgeIssueApi, neutralize_forge_text, truncate_chars};
use factory_core::intake::{
    ClaimedOutboxItem, OutboxRenderContext, StatusOutboxStore, WebhookDeliveryStore,
    WorkItemStatus, WorkSourceKind,
};
use factory_core::ports::Clock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const LEASE_TTL: Duration = Duration::from_secs(60);
const BATCH_LIMIT: u32 = 20;
const MAX_ATTEMPTS: u32 = 10;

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

    /// Runs the status-reporting loop until `cancel` fires.
    pub async fn run_until_cancelled(self, cancel: CancellationToken) {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            if let Err(err) = self.tick_once().await {
                warn!(error = %err, "status reporter tick failed");
            }
            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
    }

    /// Processes up to [`BATCH_LIMIT`] due outbox items once (useful in tests).
    ///
    /// # Errors
    ///
    /// Returns store errors from claiming due outbox rows.
    pub async fn tick_once(&self) -> Result<usize, factory_core::error::StoreError> {
        let Some(forge_issues) = &self.forge_issues else {
            return Ok(0);
        };
        let claimed = self.outbox.claim_due_outbox(LEASE_TTL, BATCH_LIMIT).await?;
        let count = claimed.len();
        for item in claimed {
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
        let backoff = retry_backoff_seconds(item.attempts);
        let next_at = finished_at + chrono::Duration::seconds(backoff);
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

fn retry_backoff_seconds(attempts: u32) -> i64 {
    let exp = attempts.saturating_sub(1).min(6);
    let base = 5_i64.saturating_mul(1_i64 << exp).min(600);
    // Lightweight full jitter via getrandom (no extra rand dependency).
    let mut buf = [0_u8; 8];
    let jitter = if getrandom::fill(&mut buf).is_ok() {
        let raw = u64::from_le_bytes(buf);
        let bound = u64::try_from(base.max(1)).unwrap_or(1);
        i64::try_from(raw % bound).unwrap_or(0)
    } else {
        base / 2
    };
    (base / 2).saturating_add(jitter).max(1)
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
    } else if let Some(detail) = item
        .status_detail
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        && matches!(
            item.status,
            WorkItemStatus::Failed | WorkItemStatus::TimedOut | WorkItemStatus::Cancelled
        )
    {
        let safe = truncate_chars(&neutralize_forge_text(detail), 500);
        lines.push(format!("- **Detail**: {safe}"));
    }
    lines.join("\n")
}
