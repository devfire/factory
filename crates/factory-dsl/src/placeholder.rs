//! Validation of `{{...}}` placeholders in rendered text fields.
//!
//! The renderer (`factory-core` `render_prompt_template` and
//! `render_work_item_placeholders`) substitutes a fixed list of names and
//! leaves everything else as literal text, so a misspelled placeholder
//! silently becomes part of the prompt/title/body. Validation rejects
//! unknown names inside the `run.*`, `input.*` and `work_item.*`
//! namespaces for each field; any other `{{...}}` text is left alone.

/// Names substituted in an `omp_yolo` prompt (see `render_prompt_template`).
pub(crate) const PROMPT_PLACEHOLDERS: &[&str] = &[
    "run.workflow_sha256",
    "run.prompt",
    "input.approval_feedback",
    "input.approval_feedback_section",
    "work_item.title",
    "work_item.url",
    "work_item.issue_number",
    "work_item.close_keyword",
];

/// Names substituted in `git_publish` change-request title/body (see
/// `render_work_item_title_placeholders` / `render_work_item_placeholders`).
/// `run.*` and `input.*` are not substituted there and are rejected.
pub(crate) const WORK_ITEM_PLACEHOLDERS: &[&str] = &[
    "work_item.title",
    "work_item.url",
    "work_item.issue_number",
    "work_item.close_keyword",
];

/// Appends an issue for every unknown `run.*`/`input.*`/`work_item.*`
/// placeholder in `text`. Placeholder syntax matches the renderer
/// exactly: `{{name}}` with no surrounding whitespace.
pub(crate) fn validate_placeholders(
    state_name: &str,
    field: &str,
    text: &str,
    allowed: &[&str],
    issues: &mut Vec<String>,
) {
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            return;
        };
        let name = &after_open[..close];
        if (name.starts_with("run.")
            || name.starts_with("input.")
            || name.starts_with("work_item."))
            && !allowed.contains(&name)
        {
            issues.push(format!(
                "state `{state_name}`: `{field}` uses unknown placeholder `{{{{{name}}}}}` \
                 (supported: {})",
                allowed.join(", ")
            ));
        }
        rest = &after_open[close + 2..];
    }
}
