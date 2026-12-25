//! Rule-matching, payload-age, and work-item construction helpers for
//! [`super::github_intake::GithubIntakeService`].

use chrono::{DateTime, Duration, Utc};
use factory_core::identity::AuthContext;
use factory_core::ids::IntakeRuleId;
use factory_core::intake::{
    IntakeRule, MAX_WORK_ITEM_BODY_BYTES, MAX_WORK_ITEM_TITLE_BYTES, NewWorkItem, TriggerFilter,
    WebhookIngestOutcome, WebhookRepoTarget, WorkItemCreator, WorkItemStatus, WorkSourceKind,
    render_work_item_prompt, truncate_utf8_bytes,
};

use crate::dto::webhooks::{GithubIssuePayload, WebhookAckResponse, WebhookOutcomeDto};

const MAX_REPLAY_PAYLOAD_AGE_DAYS: i64 = 170;

pub(crate) fn validate_github_headers<'a>(
    delivery_id: &'a str,
    event: &'a str,
) -> Option<(&'a str, &'a str)> {
    let delivery_id = delivery_id.trim();
    let event = event.trim();
    if delivery_id.is_empty()
        || delivery_id.len() > 128
        || delivery_id.chars().any(char::is_control)
        || event.is_empty()
        || event.len() > 64
        || event.chars().any(char::is_control)
    {
        return None;
    }
    Some((delivery_id, event))
}

pub(crate) fn map_ingest_outcome(outcome: &WebhookIngestOutcome) -> WebhookAckResponse {
    match outcome {
        WebhookIngestOutcome::Accepted { work_item_id } => {
            WebhookAckResponse::accepted(work_item_id.as_uuid())
        }
        WebhookIngestOutcome::Deduplicated { work_item_id } => {
            WebhookAckResponse::deduplicated(work_item_id.as_uuid())
        }
        WebhookIngestOutcome::DuplicateDelivery => WebhookAckResponse::duplicate_delivery(),
        WebhookIngestOutcome::CancelledQueued { .. } => {
            WebhookAckResponse::simple(WebhookOutcomeDto::CancelledQueued)
        }
        WebhookIngestOutcome::Ignored(o) => WebhookAckResponse::simple((*o).into()),
    }
}

pub(crate) fn is_payload_too_old(updated_at: Option<&str>, now: DateTime<Utc>) -> bool {
    let Some(raw) = updated_at else {
        return false;
    };
    let Ok(ts) = DateTime::parse_from_rfc3339(raw) else {
        return false;
    };
    now.signed_duration_since(ts.with_timezone(&Utc)) > Duration::days(MAX_REPLAY_PAYLOAD_AGE_DAYS)
}

pub(crate) fn find_labeled_rule(rules: Vec<IntakeRule>, label_name: &str) -> Option<IntakeRule> {
    rules.into_iter().find(|r| {
        matches!(
            &r.filter,
            TriggerFilter::GithubIssueLabeled { label }
                if label.eq_ignore_ascii_case(label_name)
        )
    })
}

pub(crate) fn find_labeled_rule_ids(rules: Vec<IntakeRule>, label_name: &str) -> Vec<IntakeRuleId> {
    rules
        .into_iter()
        .filter(|r| {
            matches!(
                &r.filter,
                TriggerFilter::GithubIssueLabeled { label }
                    if label.eq_ignore_ascii_case(label_name)
            )
        })
        .map(|r| r.id)
        .collect()
}

pub(crate) fn find_assigned_rule(rules: Vec<IntakeRule>, assignee: &str) -> Option<IntakeRule> {
    rules.into_iter().find(|r| {
        matches!(
            &r.filter,
            TriggerFilter::GithubIssueAssigned { assignee: expected }
                if expected
                    .as_deref()
                    .is_none_or(|exp| exp.eq_ignore_ascii_case(assignee))
        )
    })
}

pub(crate) fn find_mention_rule(
    rules: Vec<IntakeRule>,
    comment_body: &str,
    default_slug: &str,
) -> Option<IntakeRule> {
    rules.into_iter().find(|r| {
        let TriggerFilter::GithubIssueCommentMention { mention_handle } = &r.filter else {
            return false;
        };
        let handle = mention_handle.as_deref().unwrap_or(default_slug);
        !handle.is_empty() && comment_mentions_handle(comment_body, handle)
    })
}

pub(crate) fn comment_mentions_handle(body: &str, handle: &str) -> bool {
    let needle = format!(
        "@{}",
        handle.trim().trim_start_matches('@').to_ascii_lowercase()
    );
    let lower = body.to_ascii_lowercase();
    let mut start = 0;
    while let Some(pos) = lower.get(start..).and_then(|s| s.find(&needle)) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !lower
                .get(..abs)
                .and_then(|s| s.chars().next_back())
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after = abs + needle.len();
        let after_ok = after >= lower.len()
            || !lower
                .get(after..)
                .and_then(|s| s.chars().next())
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

pub(crate) fn build_github_issue_work_item(
    target: &WebhookRepoTarget,
    auth: AuthContext,
    issue: &GithubIssuePayload,
    trigger_comment_id: Option<i64>,
    trigger_comment: Option<&str>,
    rule: IntakeRule,
    default_branch: Option<&str>,
) -> NewWorkItem {
    let title = truncate_utf8_bytes(issue.title.trim(), MAX_WORK_ITEM_TITLE_BYTES);
    let title = if title.is_empty() {
        format!("Issue #{}", issue.number)
    } else {
        title.to_owned()
    };
    let body = truncate_utf8_bytes(
        issue.body.as_deref().unwrap_or(""),
        MAX_WORK_ITEM_BODY_BYTES,
    )
    .to_owned();
    let url = issue
        .html_url
        .as_deref()
        .filter(|u| url::Url::parse(u).is_ok_and(|parsed| parsed.scheme() == "https"))
        .map(str::to_owned);
    let prompt = render_work_item_prompt(
        &rule.prompt_template,
        &title,
        &body,
        url.as_deref(),
        trigger_comment,
    );
    let target_ref = if rule.target_ref.trim().is_empty() {
        default_branch
            .filter(|b| factory_dsl::is_valid_branch(b))
            .unwrap_or("HEAD")
            .to_owned()
    } else {
        rule.target_ref
    };

    NewWorkItem {
        tenant_id: target.tenant_id,
        repository_id: target.repository_id,
        rule_id: Some(rule.id),
        schedule_id: None,
        source_id: None,
        source_kind: WorkSourceKind::GithubIssue,
        external_dedup_key: Some(format!("gh:issue:{}", issue.number)),
        external_id: Some(issue.id.to_string()),
        external_url: url,
        external_issue_number: Some(issue.number),
        trigger_comment_id,
        title,
        body,
        prompt,
        target_ref,
        workflow_id: rule.workflow_id,
        verify_command: rule.verify_command,
        limits: rule.limits,
        priority: rule.priority,
        initial_status: WorkItemStatus::Queued,
        triage_required: false,
        creator: WorkItemCreator::User {
            user_id: auth.user_id,
            login: auth.login,
        },
    }
}
