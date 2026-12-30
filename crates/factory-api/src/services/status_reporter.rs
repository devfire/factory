//! Background coalesced status-reporting loop (issue #146 Phase 2).
//!
//! Claims due rows from `intake_status_outbox` with a 60s database-clock lease,
//! renders a neutralized Markdown status comment containing
//! `<!-- factory:work-item:{id} -->`, upserts it on the source GitHub issue,
//! and completes the claimed generation (keeping the row pending if a newer
//! generation arrived while the outbound HTTP call was in flight).

use std::sync::Arc;
use std::time::Duration;

use factory_core::events::{ChangeEvent, ChangeSubscription, next_wake, sleep_if_due};
use factory_core::forge::{ForgeIssueApi, neutralize_forge_text};
use factory_core::intake::{
    ClaimedOutboxItem, OutboxRenderContext, StatusOutboxStore, WebhookDeliveryStore,
    WorkItemStatus, WorkSourceKind,
};
use factory_core::model::RetryPolicy;
use factory_core::ports::Clock;
use factory_core::text::truncate_chars;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

const MIN_IDLE: Duration = Duration::from_millis(500);
const ERROR_BACKOFF: Duration = Duration::from_secs(5);
const LEASE_TTL: Duration = Duration::from_secs(60);
/// Claim one row per send: a batch claimed together ages behind the
/// earlier sends and can outlive the shared lease, letting a second
/// replica create a duplicate status comment (#317 §3).
const CLAIM_LIMIT: u32 = 1;
/// Upper bound for one whole send (render + GitHub upsert + bookkeeping).
/// Must stay below `LEASE_TTL` so the lease is still held when the send
/// finishes; on timeout the row is retried after lease expiry and the
/// upsert converges on the existing comment once one was created.
const SEND_TIMEOUT: Duration = Duration::from_secs(45);
/// Safety bound on transient delivery retries, in attempts. Transient
/// failures are shared-dependency failures (`ForgeError::Api` — the
/// `is_transient()` set: a GitHub outage or rate-limit), so the cause is
/// the forge being down, not this item: at 10 attempts a ~30-minute outage
/// permanently dead-lettered every queued status update. 1,008 attempts is
/// ~7 days at the capped 600s interval (full jitter halves the average), so
/// only a multi-day outage — not a half-hour or 1-hour one — dead-letters.
/// Mirrors `backlog_dispatcher.rs` (#455).
const MAX_ATTEMPTS: u32 = 1_008;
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
    /// soon as `changes` reports a work-item change. Retries and expired
    /// claims are slept for.
    pub async fn run_until_cancelled(
        self,
        mut changes: ChangeSubscription,
        cancel: CancellationToken,
    ) {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let floor = match self.tick_once(&cancel).await {
                // A full batch may have left more due.
                Ok(count) if u32::try_from(count).is_ok_and(|n| n >= CLAIM_LIMIT) => continue,
                Ok(_) => MIN_IDLE,
                Err(err) => {
                    warn!(error = %err, "status reporter tick failed");
                    ERROR_BACKOFF
                }
            };
            let delay = self.next_due().await.map(|due| due.max(floor));
            tokio::select! {
                () = cancel.cancelled() => break,
                () = sleep_if_due(delay) => {}
                () = next_wake(Some(&mut changes), queues_update) => {}
            }
        }
    }

    async fn next_due(&self) -> Option<Duration> {
        // Without a forge nothing is ever claimed, so due rows stay due.
        self.forge_issues.as_ref()?;
        self.outbox.next_outbox_due().await.unwrap_or_else(|err| {
            warn!(error = %err, "status reporter next-due lookup failed");
            Some(ERROR_BACKOFF)
        })
    }

    /// Processes up to `CLAIM_LIMIT` due outbox items once (useful in tests).
    ///
    /// # Errors
    ///
    /// Returns store errors from claiming due outbox rows.
    pub async fn tick_once(
        &self,
        cancel: &CancellationToken,
    ) -> Result<usize, factory_core::error::IntakeStoreError> {
        let Some(forge_issues) = &self.forge_issues else {
            return Ok(0);
        };
        let claimed = self.outbox.claim_due_outbox(LEASE_TTL, CLAIM_LIMIT).await?;
        let count = claimed.len();
        for item in claimed {
            if cancel.is_cancelled() {
                break;
            }
            // Bound the whole send below the lease TTL: a send that
            // outlives its lease could race another replica creating a
            // second status comment (#317 §3). On timeout the row stays
            // claimed and is retried after expiry.
            if tokio::time::timeout(SEND_TIMEOUT, self.deliver_one(forge_issues.as_ref(), &item))
                .await
                .is_err()
            {
                warn!(
                    work_item_id = %item.work_item_id,
                    "status delivery exceeded send timeout; rescheduling retry"
                );
                // Outside the timed future so the reschedule itself is not
                // cancelled by `SEND_TIMEOUT` (#456). A timeout is treated as
                // transient: the upsert may have landed, and the retry
                // converges on the existing comment.
                let err = factory_core::forge::ForgeError::Api;
                let msg = err.to_string();
                self.handle_delivery_error(&item, &msg, true).await;
            }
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
                // Store load failures share the delivery retry budget
                // (#456); `IntakeStoreError::is_transient()` is Backend-only,
                // so a definite store answer dead-letters instead of
                // retrying forever.
                let msg = err.to_string();
                let transient = err.is_transient();
                self.handle_delivery_error(item, &msg, transient).await;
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
                let msg = err.to_string();
                let transient = err.is_transient();
                self.handle_delivery_error(item, &msg, transient).await;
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

    /// Reschedules a failed delivery with jittered backoff, or dead-letters
    /// it once the transient retry budget is exhausted (#455, #456). Single
    /// source for the budget/backoff/dead-letter decision shared by forge
    /// errors, render-context load errors, and send timeouts.
    async fn handle_delivery_error(&self, item: &ClaimedOutboxItem, msg: &str, transient: bool) {
        let finished_at = self.clock.now();
        if !transient || item.attempts >= MAX_ATTEMPTS {
            warn!(
                work_item_id = %item.work_item_id,
                error = %msg,
                attempts = item.attempts,
                "status outbox dead-lettered; issue comment will not be updated"
            );
            metrics::counter!("factory_status_outbox_dead_letter_total").increment(1);
            if let Err(store_err) = self
                .outbox
                .mark_dead_letter(
                    item.work_item_id,
                    item.claim_token,
                    item.generation,
                    msg,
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
                msg,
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
        | ChangeEvent::TaskOutput { .. }
        | ChangeEvent::TraceSpans { .. }
        | ChangeEvent::TraceExport => false,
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
        // Truncate before escaping so the cut cannot split an entity (#411).
        let safe = neutralize_forge_text(&truncate_chars(reason, 500));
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

    fn render_context() -> OutboxRenderContext {
        let run_id = RunId::from_uuid(Uuid::from_u128(7));
        OutboxRenderContext {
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
        }
    }

    #[test]
    fn failed_comment_omits_run_output() {
        let run_id = RunId::from_uuid(Uuid::from_u128(7));
        let ctx = render_context();
        let base = Url::parse("https://factory.example.com").unwrap();
        let comment = render_status_comment(&ctx, Some(&base));
        assert!(!comment.contains("internal-db-42"));
        assert!(!comment.contains("connection refused"));
        assert!(comment.contains("The run failed."));
        assert!(comment.contains(&format!("/ui/runs/{run_id}")));
    }

    #[derive(Debug, Default)]
    struct FakeOutbox {
        claim_limits: std::sync::Mutex<Vec<u32>>,
        delivered: std::sync::Mutex<usize>,
        rescheduled: std::sync::Mutex<usize>,
        dead_lettered: std::sync::Mutex<usize>,
        /// Attempts stamped on claimed rows (default 0).
        claim_attempts: u32,
        /// Claim nothing, and fail the first next-due lookup.
        idle: bool,
        due_lookups: std::sync::Mutex<usize>,
    }

    #[async_trait::async_trait]
    impl StatusOutboxStore for FakeOutbox {
        async fn claim_due_outbox(
            &self,
            _lease_ttl: Duration,
            limit: u32,
        ) -> Result<Vec<ClaimedOutboxItem>, factory_core::error::IntakeStoreError> {
            self.claim_limits.lock().unwrap().push(limit);
            if self.idle {
                return Ok(Vec::new());
            }
            Ok((0..limit.min(2))
                .map(|i| ClaimedOutboxItem {
                    work_item_id: WorkItemId::from_uuid(Uuid::from_u128(10 + u128::from(i))),
                    tenant_id: Uuid::from_u128(1),
                    generation: 1,
                    claim_token: Uuid::from_u128(100 + u128::from(i)),
                    attempts: self.claim_attempts,
                })
                .collect())
        }

        async fn next_outbox_due(
            &self,
        ) -> Result<Option<Duration>, factory_core::error::IntakeStoreError> {
            let mut lookups = self.due_lookups.lock().unwrap();
            *lookups += 1;
            if self.idle && *lookups == 1 {
                return Err(factory_core::error::SharedStoreError::Backend {
                    message: "blip".to_owned(),
                    source: None,
                }
                .into());
            }
            Ok(None)
        }

        async fn mark_delivered(
            &self,
            _work_item_id: WorkItemId,
            _claim_token: Uuid,
            _claimed_generation: i64,
            _status_comment_id: Option<i64>,
            _now: chrono::DateTime<chrono::Utc>,
        ) -> Result<(), factory_core::error::IntakeStoreError> {
            *self.delivered.lock().unwrap() += 1;
            Ok(())
        }

        async fn reschedule_retry(
            &self,
            _work_item_id: WorkItemId,
            _claim_token: Uuid,
            _claimed_generation: i64,
            _next_attempt_at: chrono::DateTime<chrono::Utc>,
            _error: &str,
            _now: chrono::DateTime<chrono::Utc>,
        ) -> Result<(), factory_core::error::IntakeStoreError> {
            *self.rescheduled.lock().unwrap() += 1;
            Ok(())
        }

        async fn mark_dead_letter(
            &self,
            _work_item_id: WorkItemId,
            _claim_token: Uuid,
            _claimed_generation: i64,
            _error: &str,
            _now: chrono::DateTime<chrono::Utc>,
        ) -> Result<(), factory_core::error::IntakeStoreError> {
            *self.dead_lettered.lock().unwrap() += 1;
            Ok(())
        }
    }

    struct FakeWebhooks {
        /// When true, `load_outbox_render_context` pends forever, so only
        /// the send timeout can end the tick.
        pending_context: bool,
        render_context: Option<OutboxRenderContext>,
    }

    #[async_trait::async_trait]
    impl WebhookDeliveryStore for FakeWebhooks {
        async fn find_repository_by_forge_ids(
            &self,
            _installation_id: i64,
            _forge_repository_id: i64,
        ) -> Result<
            Option<factory_core::intake::WebhookRepoTarget>,
            factory_core::error::IntakeStoreError,
        > {
            Ok(None)
        }

        async fn resolve_github_sender_auth(
            &self,
            _tenant_id: Uuid,
            _github_user_id: i64,
        ) -> Result<
            Option<factory_core::identity::AuthContext>,
            factory_core::error::IntakeStoreError,
        > {
            Ok(None)
        }

        async fn record_webhook_and_enqueue(
            &self,
            _delivery: &factory_core::intake::WebhookDeliveryRecord,
            _work_item: Option<&factory_core::intake::NewWorkItem>,
            _now: chrono::DateTime<chrono::Utc>,
        ) -> Result<factory_core::intake::WebhookIngestOutcome, factory_core::error::IntakeStoreError>
        {
            Ok(factory_core::intake::WebhookIngestOutcome::DuplicateDelivery)
        }

        async fn record_webhook_and_cancel(
            &self,
            _delivery: &factory_core::intake::WebhookDeliveryRecord,
            _tenant_id: Uuid,
            _repository_id: factory_core::ids::RepositoryId,
            _dedup_key: &str,
            _reason: &str,
            _rule_ids: Option<&[factory_core::ids::IntakeRuleId]>,
            _now: chrono::DateTime<chrono::Utc>,
        ) -> Result<factory_core::intake::WebhookIngestOutcome, factory_core::error::IntakeStoreError>
        {
            Ok(factory_core::intake::WebhookIngestOutcome::DuplicateDelivery)
        }

        async fn load_outbox_render_context(
            &self,
            _tenant_id: Uuid,
            _work_item_id: WorkItemId,
        ) -> Result<Option<OutboxRenderContext>, factory_core::error::IntakeStoreError> {
            if self.pending_context {
                std::future::pending().await
            } else {
                Ok(self.render_context.clone())
            }
        }
    }

    #[derive(Debug)]
    struct FakeForgeIssues;

    #[async_trait::async_trait]
    impl factory_core::forge::ForgeIssueApi for FakeForgeIssues {
        async fn upsert_issue_comment(
            &self,
            _grant: &RepositoryGrant,
            _issue_number: u64,
            _work_item_id: WorkItemId,
            _existing_comment_id: Option<i64>,
            _body: &str,
        ) -> Result<i64, factory_core::forge::ForgeError> {
            Ok(1)
        }

        async fn sender_has_repo_write_access(
            &self,
            _grant: &RepositoryGrant,
            _username: &str,
        ) -> Result<bool, factory_core::forge::ForgeError> {
            Ok(true)
        }
    }

    #[derive(Debug)]
    struct FakeForgeIssuesFailing;

    #[async_trait::async_trait]
    impl factory_core::forge::ForgeIssueApi for FakeForgeIssuesFailing {
        async fn upsert_issue_comment(
            &self,
            _grant: &RepositoryGrant,
            _issue_number: u64,
            _work_item_id: WorkItemId,
            _existing_comment_id: Option<i64>,
            _body: &str,
        ) -> Result<i64, factory_core::forge::ForgeError> {
            Err(factory_core::forge::ForgeError::Api)
        }

        async fn sender_has_repo_write_access(
            &self,
            _grant: &RepositoryGrant,
            _username: &str,
        ) -> Result<bool, factory_core::forge::ForgeError> {
            Ok(true)
        }
    }

    #[derive(Debug)]
    struct FakeClock;

    impl Clock for FakeClock {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_reporter_retries_a_failed_lookup_and_then_only_waits() {
        let outbox = Arc::new(FakeOutbox {
            idle: true,
            ..FakeOutbox::default()
        });
        let reporter = StatusReporter::new(
            outbox.clone(),
            Arc::new(FakeWebhooks {
                pending_context: true,
                render_context: None,
            }),
            Some(Arc::new(FakeForgeIssues)),
            None,
            Arc::new(FakeClock),
        );
        let bus = factory_core::events::BroadcastEventBus::default();
        let changes = factory_core::events::EventBus::subscribe(&bus);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(reporter.run_until_cancelled(changes, cancel.clone()));

        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(outbox.claim_limits.lock().unwrap().len(), 2);
        cancel.cancel();
        task.await.unwrap();
    }

    // #317 §3: one claim per send, and a send that never finishes is
    // abandoned before its lease expires instead of racing a second
    // replica into a duplicate status comment. The render-context load
    // pends forever, so only the send timeout can end the tick; paused
    // time makes that timeout elapse without real waiting.
    #[tokio::test(start_paused = true)]
    async fn tick_claims_one_row_and_bounds_the_send_below_the_lease() {
        let outbox = Arc::new(FakeOutbox {
            claim_attempts: 10,
            ..FakeOutbox::default()
        });
        let reporter = StatusReporter::new(
            outbox.clone(),
            Arc::new(FakeWebhooks {
                pending_context: true,
                render_context: None,
            }),
            Some(Arc::new(FakeForgeIssues)),
            None,
            Arc::new(FakeClock),
        );
        let claimed = reporter.tick_once(&CancellationToken::new()).await.unwrap();
        assert_eq!(claimed, 1);
        assert_eq!(outbox.claim_limits.lock().unwrap().as_slice(), [1]);
        assert_eq!(*outbox.delivered.lock().unwrap(), 0);
        // #456: the timed-out send is rescheduled (not abandoned), even at
        // the old 10-attempt ceiling.
        assert_eq!(*outbox.rescheduled.lock().unwrap(), 1);
        assert_eq!(*outbox.dead_lettered.lock().unwrap(), 0);
    }

    // #455: a transient forge error at the old 10-attempt ceiling must
    // reschedule (not dead-letter): the retry budget now covers a
    // multi-day GitHub outage.
    #[tokio::test]
    async fn transient_error_at_old_ceiling_reschedules() {
        let outbox = Arc::new(FakeOutbox {
            claim_attempts: 10,
            ..FakeOutbox::default()
        });
        let reporter = StatusReporter::new(
            outbox.clone(),
            Arc::new(FakeWebhooks {
                pending_context: false,
                render_context: Some(render_context()),
            }),
            Some(Arc::new(FakeForgeIssuesFailing)),
            None,
            Arc::new(FakeClock),
        );
        reporter.tick_once(&CancellationToken::new()).await.unwrap();
        assert_eq!(*outbox.rescheduled.lock().unwrap(), 1);
        assert_eq!(*outbox.dead_lettered.lock().unwrap(), 0);
    }
}
