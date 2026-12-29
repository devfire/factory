//! Rule-matching, payload-age, and work-item construction helpers for
//! [`super::github_intake::GithubIntakeService`].

use chrono::{DateTime, Duration, Utc};
use factory_core::identity::AuthContext;
use factory_core::ids::IntakeRuleId;
use factory_core::intake::{
    IntakeRule, MAX_WORK_ITEM_BODY_BYTES, MAX_WORK_ITEM_TITLE_BYTES, NewWorkItem, TriggerFilter,
    WebhookIngestOutcome, WebhookRepoTarget, WorkItemCreator, WorkItemStatus, WorkSourceKind,
    render_work_item_prompt,
};
use factory_core::text::truncate_bytes;

use crate::dto::webhooks::{GithubIssuePayload, WebhookAckResponse, WebhookOutcomeDto};
use crate::error::ApiError;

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

pub(crate) fn map_ingest_outcome(
    outcome: &WebhookIngestOutcome,
) -> Result<WebhookAckResponse, ApiError> {
    match outcome {
        WebhookIngestOutcome::Accepted { work_item_id } => {
            Ok(WebhookAckResponse::accepted(work_item_id.as_uuid()))
        }
        WebhookIngestOutcome::Deduplicated { work_item_id } => {
            Ok(WebhookAckResponse::deduplicated(work_item_id.as_uuid()))
        }
        WebhookIngestOutcome::DuplicateDelivery => Ok(WebhookAckResponse::duplicate_delivery()),
        WebhookIngestOutcome::CancelledQueued { .. } => {
            Ok(WebhookAckResponse::simple(WebhookOutcomeDto::CancelledQueued))
        }
        // Nothing was recorded for a backlog-full delivery, so answer 503
        // and let GitHub redeliver once capacity frees up (#317.7).
        WebhookIngestOutcome::BacklogFull => Err(ApiError::service_unavailable(
            "tenant reached max active work items; delivery not recorded, safe to redeliver",
        )
        .with_retry_after(60)),
        WebhookIngestOutcome::Ignored(o) => Ok(WebhookAckResponse::simple((*o).into())),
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
    // GitHub does not notify on mentions inside quoted replies, fenced
    // code blocks, or inline code, so blank those regions before matching.
    let lower = strip_non_mention_regions(body).to_ascii_lowercase();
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

/// Blanks the regions of a Markdown comment body that GitHub does not treat
/// as mentions: fenced code blocks, blockquoted lines, and inline code
/// spans. Blanking (rather than deleting) keeps byte offsets stable.
fn strip_non_mention_regions(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut fence: Option<char> = None;
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let is_backtick_fence = trimmed.starts_with("```");
        let is_tilde_fence = trimmed.starts_with("~~~");
        if fence.is_some() {
            if (fence == Some('`') && is_backtick_fence)
                || (fence == Some('~') && is_tilde_fence)
            {
                fence = None;
            }
            blank_line(line, &mut out);
        } else if is_backtick_fence {
            fence = Some('`');
            blank_line(line, &mut out);
        } else if is_tilde_fence {
            fence = Some('~');
            blank_line(line, &mut out);
        } else if trimmed.starts_with('>') {
            blank_line(line, &mut out);
        } else {
            strip_inline_code(line, &mut out);
        }
    }
    out
}

fn blank_line(line: &str, out: &mut String) {
    for c in line.chars() {
        out.push(if c == '\n' { '\n' } else { ' ' });
    }
}

/// Blanks inline code spans (a backtick run and its matching closer) in
/// `line`, appending the rest verbatim. An unmatched backtick run is
/// literal text, so it is kept.
fn strip_inline_code(line: &str, out: &mut String) {
    let mut rest = line;
    while let Some(open_at) = rest.find('`') {
        let after = &rest[open_at..];
        let run_len = after.len() - after.trim_start_matches('`').len();
        let content = &after[run_len..];
        let Some(close_at) = find_backtick_run(content, run_len) else {
            out.push_str(&rest[..open_at + run_len]);
            rest = content;
            continue;
        };
        out.push_str(&rest[..open_at]);
        blank_line(&rest[open_at..open_at + run_len + close_at + run_len], out);
        rest = &rest[open_at + run_len + close_at + run_len..];
    }
    out.push_str(rest);
}

/// Returns the start index of the first backtick run of exactly `len`
/// backticks in `text`, or `None` if there is no such run.
fn find_backtick_run(text: &str, len: usize) -> Option<usize> {
    let mut offset = 0;
    while let Some(pos) = text.get(offset..)?.find('`') {
        let run_start = offset + pos;
        let after = text.get(run_start..)?;
        let run_len = after.len() - after.trim_start_matches('`').len();
        if run_len == len {
            return Some(run_start);
        }
        offset = run_start + run_len;
    }
    None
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
    let title = truncate_bytes(issue.title.trim(), MAX_WORK_ITEM_TITLE_BYTES);
    let title = if title.is_empty() {
        format!("Issue #{}", issue.number)
    } else {
        title.to_owned()
    };
    let body = truncate_bytes(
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

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use factory_core::intake::{WebhookIngestOutcome, WebhookOutcome};

    use super::{comment_mentions_handle, map_ingest_outcome};
    use crate::dto::webhooks::WebhookOutcomeDto;

    #[test]
    fn backlog_full_is_503_and_archived_workflow_is_recorded_ignore() {
        // #317.7: at the cap nothing is recorded, so redelivery must be
        // possible (503); an archived workflow is a recorded ignore (200).
        let err = map_ingest_outcome(&WebhookIngestOutcome::BacklogFull).expect_err("backlog full");
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        let ack = map_ingest_outcome(&WebhookIngestOutcome::Ignored(
            WebhookOutcome::IgnoredWorkflowArchived,
        ))
        .expect("recorded ignore");
        assert_eq!(ack.outcome, WebhookOutcomeDto::IgnoredWorkflowArchived);
        assert!(!ack.duplicate);
    }

    #[test]
    fn mentions_in_quotes_and_code_do_not_trigger() {
        assert!(comment_mentions_handle(
            "please @factory take a look",
            "factory"
        ));
        assert!(!comment_mentions_handle(
            "> @factory take a look",
            "factory"
        ));
        assert!(!comment_mentions_handle(
            "```\n@factory take a look\n```",
            "factory"
        ));
        assert!(!comment_mentions_handle("run `@factory` now", "factory"));
        assert!(!comment_mentions_handle(
            "run ``code @factory`` now",
            "factory"
        ));
        // A real mention after quoted/code regions still triggers.
        assert!(comment_mentions_handle(
            "> quoted `@factory`\n\n@factory please",
            "factory"
        ));
    }
}
