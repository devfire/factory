use crate::ast::GitPublishAction;

use super::{MAX_BRANCH_NAME_LEN, MAX_CHANGE_REQUEST_TITLE_LEN, MAX_TEXT_LEN};

/// Returns whether `s` is a valid git branch name accepted by both DSL
/// validation and the runtime forge broker (matching `git check-ref-format`).
#[must_use]
pub fn is_valid_branch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_BRANCH_NAME_LEN
        && !s.starts_with('-')
        && !s.starts_with('/')
        && !s.ends_with('/')
        && !s.ends_with('.')
        && s != "@"
        && !s.contains("..")
        && !s.contains("//")
        && !s.contains("@{")
        && s.split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && !std::path::Path::new(seg)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        })
        && s.chars().all(|c| {
            !c.is_control()
                && !c.is_whitespace()
                && !matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
}

/// Returns whether `title` is a valid `git_publish` change-request title:
/// 1..=[`MAX_CHANGE_REQUEST_TITLE_LEN`] characters, non-blank, no controls.
///
/// The only definition of the bound: DSL validation and the forge broker's
/// `ChangeRequestInput::new` both call this.
#[must_use]
pub fn is_valid_change_request_title(title: &str) -> bool {
    !title.trim().is_empty()
        && title.chars().count() <= MAX_CHANGE_REQUEST_TITLE_LEN
        && !title.chars().any(char::is_control)
}

/// Returns whether `body` is a valid `git_publish` change-request body:
/// non-blank, at most [`MAX_TEXT_LEN`] bytes, and free of control characters
/// other than `\n`, `\r` and `\t`.
///
/// The only definition of the bound: DSL validation and the forge broker's
/// `ChangeRequestInput::new` both call this.
#[must_use]
pub fn is_valid_change_request_body(body: &str) -> bool {
    !body.trim().is_empty()
        && body.len() <= MAX_TEXT_LEN
        && !body
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

pub(super) fn validate_git_publish_action(
    name: &str,
    action: &GitPublishAction,
    issues: &mut Vec<String>,
) {
    let GitPublishAction {
        change_request_base,
        change_request_title,
        change_request_body,
        ..
    } = action;
    let set = [
        change_request_base,
        change_request_title,
        change_request_body,
    ];
    if set.iter().any(|o| o.is_some()) && set.iter().any(|o| o.is_none()) {
        issues.push(format!(
            "state `{name}`: git_publish change-request fields must be set together (base, title, body)"
        ));
    }
    if let Some(base) = change_request_base
        && !is_valid_branch(base)
    {
        issues.push(format!(
            "state `{name}`: git_publish change_request_base is not a valid branch name"
        ));
    }
    if let Some(title) = change_request_title
        && !is_valid_change_request_title(title)
    {
        issues.push(format!(
            "state `{name}`: git_publish change_request_title must be 1..=200 non-whitespace chars without control characters"
        ));
    }
    if let Some(body) = change_request_body
        && !is_valid_change_request_body(body)
    {
        issues.push(format!(
            "state `{name}`: git_publish change_request_body must be non-empty, <= 16384 bytes, and free of NUL/control characters"
        ));
    }
    if let Some(title) = change_request_title {
        crate::placeholder::validate_placeholders(
            name,
            "git_publish.change_request_title",
            title,
            crate::placeholder::WORK_ITEM_PLACEHOLDERS,
            issues,
        );
    }
    if let Some(body) = change_request_body {
        crate::placeholder::validate_placeholders(
            name,
            "git_publish.change_request_body",
            body,
            crate::placeholder::WORK_ITEM_PLACEHOLDERS,
            issues,
        );
    }
    if let Some(title) = change_request_title
        && !has_literal_text(title)
    {
        issues.push(format!(
            "state `{name}`: git_publish change_request_title is made only of `{{{{work_item.*}}}}` placeholders and renders empty without a work item"
        ));
    }
    if let Some(body) = change_request_body
        && !has_literal_text(body)
    {
        issues.push(format!(
            "state `{name}`: git_publish change_request_body is made only of `{{{{work_item.*}}}}` placeholders and renders empty without a work item"
        ));
    }
}

/// Whether `text` has any literal content once the `{{work_item.*}}`
/// placeholders are removed. A text made only of placeholders renders
/// empty on runs without a work item, so it can only fail at publish time.
fn has_literal_text(text: &str) -> bool {
    let stripped = text
        .replace("{{work_item.title}}", "")
        .replace("{{work_item.url}}", "")
        .replace("{{work_item.issue_number}}", "")
        .replace("{{work_item.close_keyword}}", "");
    !stripped.trim().is_empty()
}
