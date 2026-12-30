//! GitHub webhook ingestion service (issue #146 Phase 2):
//! signature verification, bot rejection, `github.com`-only host guard,
//! Factory identity + `run_access` + live GitHub write-access verification,
//! per-sender rate limiting, rule matching, and atomic delivery dedup + enqueue/cancel.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::identity::AuthContext;
use factory_core::ids::IntakeRuleId;
use factory_core::intake::{
    IntakeRule, IntakeRuleStore, TriggerKind, WebhookDeliveryRecord, WebhookDeliveryStore,
    WebhookIngestOutcome, WebhookOutcome, WebhookRepoTarget,
};
use factory_core::ports::Clock;
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;

use super::github_intake_match::{
    build_github_issue_work_item, find_assigned_rule, find_labeled_rule, find_labeled_rule_ids,
    find_mention_rule, is_payload_too_old, map_ingest_outcome, validate_github_headers,
};
use crate::dto::webhooks::{
    GithubIssuePayload, GithubUserRef, GithubWebhookPayload, WebhookAckResponse, WebhookOutcomeDto,
};
use crate::error::ApiError;
use crate::webhook_verify::{WebhookTriggerRateLimiter, body_sha256_hex, verify_hmac_sha256_hex};

/// Inputs extracted from an inbound `POST /webhooks/github` HTTP request.
pub struct GithubWebhookInput<'a> {
    pub delivery_id: &'a str,
    pub event: &'a str,
    pub signature_256: &'a str,
    pub raw_body: &'a [u8],
}

#[derive(Clone)]
struct DeliveryMeta {
    source_scope: String,
    delivery_id: String,
    body_sha256: String,
    event_type: String,
}

impl DeliveryMeta {
    fn record(
        &self,
        outcome: WebhookOutcome,
        tenant_id: Option<uuid::Uuid>,
    ) -> WebhookDeliveryRecord {
        WebhookDeliveryRecord {
            source_scope: self.source_scope.clone(),
            delivery_id: self.delivery_id.clone(),
            body_sha256: self.body_sha256.clone(),
            event_type: self.event_type.clone(),
            outcome,
            tenant_id,
        }
    }
}

#[derive(Clone)]
pub struct GithubIntakeService {
    webhook_secret: Option<SecretString>,
    webhook_store: Arc<dyn WebhookDeliveryStore>,
    rule_store: Arc<dyn IntakeRuleStore>,
    forge: Option<Arc<dyn ForgeConnectApi>>,
    forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    limiter: WebhookTriggerRateLimiter,
    clock: Arc<dyn Clock>,
}

impl GithubIntakeService {
    #[must_use]
    pub fn new(
        webhook_secret: Option<SecretString>,
        webhook_store: Arc<dyn WebhookDeliveryStore>,
        rule_store: Arc<dyn IntakeRuleStore>,
        forge: Option<Arc<dyn ForgeConnectApi>>,
        forge_issues: Option<Arc<dyn ForgeIssueApi>>,
        limiter: WebhookTriggerRateLimiter,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            webhook_secret,
            webhook_store,
            rule_store,
            forge,
            forge_issues,
            limiter,
            clock,
        }
    }

    /// Processes a signed GitHub webhook delivery end to end.
    pub async fn handle(
        &self,
        input: GithubWebhookInput<'_>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let secret = self.webhook_secret.as_ref().ok_or_else(|| {
            ApiError::unauthorized("GitHub webhook secret is not configured on this server")
        })?;
        if !verify_hmac_sha256_hex(
            secret.expose_secret().as_bytes(),
            input.raw_body,
            input.signature_256,
            "sha256=",
        ) {
            return Err(ApiError::unauthorized("invalid GitHub webhook signature"));
        }

        let (delivery_id, event) = validate_github_headers(input.delivery_id, input.event)
            .ok_or_else(|| {
                ApiError::bad_request(
                    "missing or malformed X-GitHub-Delivery / X-GitHub-Event header",
                )
            })?;

        if event == "ping" {
            return Ok(WebhookAckResponse::simple(WebhookOutcomeDto::Pong));
        }

        let payload: GithubWebhookPayload = serde_json::from_slice(input.raw_body)
            .map_err(|_| ApiError::bad_request("malformed GitHub webhook JSON payload"))?;

        let now = self.clock.now();
        let installation_id = payload.installation.as_ref().map_or(0, |i| i.id);
        let meta = DeliveryMeta {
            source_scope: format!("github:{installation_id}"),
            delivery_id: delivery_id.to_owned(),
            body_sha256: body_sha256_hex(input.raw_body),
            event_type: event.to_owned(),
        };

        let Some(sender) = payload.sender.as_ref() else {
            return self
                .record_ignored(&meta.record(WebhookOutcome::RejectedInvalid, None), now)
                .await;
        };
        if sender.kind.eq_ignore_ascii_case("bot") || sender.login.ends_with("[bot]") {
            return self
                .record_ignored(&meta.record(WebhookOutcome::IgnoredBot, None), now)
                .await;
        }

        let (Some(inst), Some(repo_ref)) = (&payload.installation, &payload.repository) else {
            return self
                .record_ignored(&meta.record(WebhookOutcome::IgnoredUnregistered, None), now)
                .await;
        };
        let Some(target) = self
            .webhook_store
            .find_repository_by_forge_ids(inst.id, repo_ref.id)
            .await?
        else {
            return self
                .record_ignored(&meta.record(WebhookOutcome::IgnoredUnregistered, None), now)
                .await;
        };

        if !target.host.eq_ignore_ascii_case("github.com") {
            return self
                .record_ignored(
                    &meta.record(
                        WebhookOutcome::IgnoredUnsupportedHost,
                        Some(target.tenant_id),
                    ),
                    now,
                )
                .await;
        }

        match event {
            "issues" => {
                self.handle_issues_event(
                    &payload,
                    sender,
                    &target,
                    repo_ref.default_branch.as_deref(),
                    &meta,
                    now,
                )
                .await
            }
            "issue_comment" => {
                self.handle_comment_event(
                    &payload,
                    sender,
                    &target,
                    repo_ref.default_branch.as_deref(),
                    &meta,
                    now,
                )
                .await
            }
            _ => {
                self.record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnsupported, Some(target.tenant_id)),
                    now,
                )
                .await
            }
        }
    }

    async fn handle_issues_event(
        &self,
        payload: &GithubWebhookPayload,
        sender: &GithubUserRef,
        target: &WebhookRepoTarget,
        default_branch: Option<&str>,
        meta: &DeliveryMeta,
        now: DateTime<Utc>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let Some(issue) = payload.issue.as_ref() else {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::RejectedInvalid, Some(target.tenant_id)),
                    now,
                )
                .await;
        };
        if issue.pull_request.is_some() {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnsupported, Some(target.tenant_id)),
                    now,
                )
                .await;
        }
        if is_payload_too_old(issue.updated_at.as_deref(), now) {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::RejectedInvalid, Some(target.tenant_id)),
                    now,
                )
                .await;
        }

        let action = payload.action.as_deref().unwrap_or("");
        match action {
            "unlabeled" | "closed" => {
                self.handle_issue_cancel(payload, sender, target, issue, action, meta, now)
                    .await
            }
            "labeled" => {
                let label = payload.label.as_ref().map_or("", |l| l.name.as_str());
                let rules = self
                    .rule_store
                    .match_rules_for_repository(
                        target.tenant_id,
                        target.repository_id,
                        TriggerKind::GithubIssueLabeled,
                        false,
                    )
                    .await?;
                self.authorize_and_enqueue(
                    target,
                    sender,
                    issue,
                    None,
                    None,
                    find_labeled_rule(rules, label),
                    default_branch,
                    meta,
                    now,
                )
                .await
            }
            "assigned" => {
                let assignee = payload.assignee.as_ref().map_or("", |u| u.login.as_str());
                let rules = self
                    .rule_store
                    .match_rules_for_repository(
                        target.tenant_id,
                        target.repository_id,
                        TriggerKind::GithubIssueAssigned,
                        false,
                    )
                    .await?;
                self.authorize_and_enqueue(
                    target,
                    sender,
                    issue,
                    None,
                    None,
                    find_assigned_rule(rules, assignee),
                    default_branch,
                    meta,
                    now,
                )
                .await
            }
            _ => {
                self.record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnsupported, Some(target.tenant_id)),
                    now,
                )
                .await
            }
        }
    }

    async fn handle_comment_event(
        &self,
        payload: &GithubWebhookPayload,
        sender: &GithubUserRef,
        target: &WebhookRepoTarget,
        default_branch: Option<&str>,
        meta: &DeliveryMeta,
        now: DateTime<Utc>,
    ) -> Result<WebhookAckResponse, ApiError> {
        if payload.action.as_deref() != Some("created") {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnsupported, Some(target.tenant_id)),
                    now,
                )
                .await;
        }
        let (Some(issue), Some(comment)) = (payload.issue.as_ref(), payload.comment.as_ref())
        else {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::RejectedInvalid, Some(target.tenant_id)),
                    now,
                )
                .await;
        };
        if issue.pull_request.is_some() || is_payload_too_old(comment.updated_at.as_deref(), now) {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnsupported, Some(target.tenant_id)),
                    now,
                )
                .await;
        }
        let default_slug = self.forge.as_deref().map_or("", ForgeConnectApi::app_slug);
        let rules = self
            .rule_store
            .match_rules_for_repository(
                target.tenant_id,
                target.repository_id,
                TriggerKind::GithubIssueCommentMention,
                false,
            )
            .await?;
        let matched = find_mention_rule(rules, &comment.body, default_slug);
        self.authorize_and_enqueue(
            target,
            sender,
            issue,
            Some(comment.id),
            Some(comment.body.as_str()),
            matched,
            default_branch,
            meta,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn authorize_and_enqueue(
        &self,
        target: &WebhookRepoTarget,
        sender: &GithubUserRef,
        issue: &GithubIssuePayload,
        trigger_comment_id: Option<i64>,
        trigger_comment: Option<&str>,
        matched_rule: Option<IntakeRule>,
        default_branch: Option<&str>,
        meta: &DeliveryMeta,
        now: DateTime<Utc>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let Some(rule) = matched_rule else {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnmatched, Some(target.tenant_id)),
                    now,
                )
                .await;
        };
        let Some(auth) = self.authorize_sender(target, sender).await? else {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnauthorized, Some(target.tenant_id)),
                    now,
                )
                .await;
        };
        if !self.limiter.allow(target.tenant_id, &sender.id.to_string()) {
            // A 200 here would be recorded by GitHub as delivered and never
            // redelivered, silently losing the trigger (#317.2). Fail with
            // 429 before recording anything. GitHub does not auto-redeliver
            // failed App deliveries, so the operator must redeliver this
            // delivery manually from GitHub (#458).
            warn!(
                tenant_id = %target.tenant_id,
                sender_id = sender.id,
                sender_login = %sender.login,
                issue_number = issue.number,
                issue_id = issue.id,
                delivery_id = %meta.delivery_id,
                event_type = %meta.event_type,
                "GitHub webhook trigger rate-limited; returning 429; GitHub does not auto-redeliver, operator must redeliver manually"
            );
            return Err(ApiError::too_many_requests(
                "GitHub webhook trigger rate limit exceeded; delivery not recorded, redeliver manually from GitHub",
            )
            .with_retry_after(60));
        }

        let new_item = build_github_issue_work_item(
            target,
            auth,
            issue,
            trigger_comment_id,
            trigger_comment,
            rule,
            default_branch,
        );
        let outcome = self
            .webhook_store
            .record_webhook_and_enqueue(
                &meta.record(WebhookOutcome::Accepted, Some(target.tenant_id)),
                Some(&new_item),
                now,
            )
            .await?;
        if matches!(outcome, WebhookIngestOutcome::BacklogFull) {
            // #458: backlog-full refusals previously wrote no log line, so
            // the lost trigger was invisible. Name the tenant and issue;
            // GitHub does not auto-redeliver, so this needs manual redelivery.
            warn!(
                tenant_id = %target.tenant_id,
                sender_id = sender.id,
                sender_login = %sender.login,
                issue_number = issue.number,
                issue_id = issue.id,
                delivery_id = %meta.delivery_id,
                event_type = %meta.event_type,
                "GitHub webhook trigger refused: tenant backlog full; returning 503; GitHub does not auto-redeliver, operator must redeliver manually"
            );
        }
        map_ingest_outcome(&outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_issue_cancel(
        &self,
        payload: &GithubWebhookPayload,
        sender: &GithubUserRef,
        target: &WebhookRepoTarget,
        issue: &GithubIssuePayload,
        action: &str,
        meta: &DeliveryMeta,
        now: DateTime<Utc>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let Some(_auth) = self.authorize_sender(target, sender).await? else {
            return self
                .record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnauthorized, Some(target.tenant_id)),
                    now,
                )
                .await;
        };
        let rule_scope: Option<Vec<IntakeRuleId>> = if action == "unlabeled" {
            let removed = payload.label.as_ref().map_or("", |l| l.name.as_str());
            let rules = self
                .rule_store
                .match_rules_for_repository(
                    target.tenant_id,
                    target.repository_id,
                    TriggerKind::GithubIssueLabeled,
                    true,
                )
                .await?;
            let ids = find_labeled_rule_ids(rules, removed);
            if ids.is_empty() {
                return self
                    .record_ignored(
                        &meta.record(WebhookOutcome::IgnoredUnmatched, Some(target.tenant_id)),
                        now,
                    )
                    .await;
            }
            Some(ids)
        } else {
            None
        };
        let dedup_key = format!("gh:issue:{}", issue.number);
        let reason = format!("cancelled via GitHub issues.{action}");
        let outcome = self
            .webhook_store
            .record_webhook_and_cancel(
                &meta.record(WebhookOutcome::CancelledQueued, Some(target.tenant_id)),
                target.tenant_id,
                target.repository_id,
                &dedup_key,
                &reason,
                rule_scope.as_deref(),
                now,
            )
            .await?;
        map_ingest_outcome(&outcome)
    }

    async fn authorize_sender(
        &self,
        target: &WebhookRepoTarget,
        sender: &GithubUserRef,
    ) -> Result<Option<AuthContext>, ApiError> {
        let Some(auth) = self
            .webhook_store
            .resolve_github_sender_auth(target.tenant_id, sender.id)
            .await?
        else {
            return Ok(None);
        };
        if !target.run_access.permits(&auth) {
            return Ok(None);
        }
        // "Could not check" is not "not authorized": a missing or failing
        // live check must surface as 503 (before any delivery is recorded)
        // so the operator can redeliver manually, never as
        // `ignored_unauthorized` (#247, #458).
        let Some(issues_api) = &self.forge_issues else {
            warn!(
                "rejecting GitHub webhook trigger: ForgeIssueApi unavailable for live write check"
            );
            return Err(ApiError::service_unavailable(
                "GitHub write-permission check unavailable: ForgeIssueApi not configured",
            ));
        };
        match issues_api
            .sender_has_repo_write_access(&target.grant(), &sender.login)
            .await
        {
            Ok(true) => Ok(Some(auth)),
            Ok(false) => Ok(None),
            Err(err) => {
                warn!(error = %err, "live GitHub collaborator permission check failed; failing closed");
                Err(ApiError::service_unavailable(format!(
                    "GitHub write-permission check failed: {err}"
                )))
            }
        }
    }

    async fn record_ignored(
        &self,
        record: &WebhookDeliveryRecord,
        now: DateTime<Utc>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let outcome = self
            .webhook_store
            .record_webhook_and_enqueue(record, None, now)
            .await?;
        map_ingest_outcome(&outcome)
    }
}
