//! Event-specific handlers (`issues`, `issue_comment`) and work-item
//! enqueue/cancel orchestration for [`GithubIntakeService`].

use chrono::{DateTime, Utc};
use factory_core::forge::ForgeConnectApi;
use factory_core::ids::IntakeRuleId;
use factory_core::intake::{
    IntakeRule, TriggerKind, WebhookIngestOutcome, WebhookOutcome, WebhookRepoTarget,
};
use tracing::warn;

use super::{DeliveryMeta, GithubIntakeService};
use crate::dto::webhooks::{
    GithubIssuePayload, GithubUserRef, GithubWebhookPayload, WebhookAckResponse,
};
use crate::error::ApiError;
use crate::services::github_intake_match::{
    build_github_issue_work_item, find_assigned_rule, find_labeled_rule, find_labeled_rule_ids,
    find_mention_rule, is_payload_too_old, map_ingest_outcome,
};

impl GithubIntakeService {
    pub(super) async fn handle_issues_event(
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

    pub(super) async fn handle_comment_event(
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
}
