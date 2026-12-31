//! Template placeholder rendering for agent prompts and change requests.

use crate::model::ClaimedTask;

/// The same work-item title rendered for each destination's text mode
/// (#411): Markdown bodies keep HTML escaping, plain-text pull-request
/// titles keep only mention/reference defanging, and agent prompts keep
/// the raw title (control characters stripped) so the model can search
/// for it verbatim. Each variant is truncated **before** escaping, so a
/// length cut can never split an entity such as `&amp;` in half.
struct WorkItemTemplateValues {
    title_markdown: String,
    title_plain: String,
    title_prompt: String,
    url: String,
    issue_number: String,
    close_keyword: String,
}

impl WorkItemTemplateValues {
    fn empty() -> Self {
        Self {
            title_markdown: String::new(),
            title_plain: String::new(),
            title_prompt: String::new(),
            url: String::new(),
            issue_number: String::new(),
            close_keyword: String::new(),
        }
    }
}

fn work_item_template_values(
    origin: Option<&crate::intake::RunWorkOrigin>,
) -> WorkItemTemplateValues {
    match origin {
        Some(orig) => {
            let raw_title = crate::text::truncate_chars(&orig.title, 140);
            WorkItemTemplateValues {
                title_markdown: crate::forge::neutralize_forge_text(&raw_title),
                title_plain: crate::forge::neutralize_forge_text_plain(&raw_title),
                title_prompt: crate::forge::strip_forge_control_characters(&raw_title),
                url: orig.external_url.clone().unwrap_or_default(),
                issue_number: orig.external_issue_number.map_or_default(|n| n.to_string()),
                close_keyword: crate::forge::change_request_link_trailer(orig).unwrap_or_default(),
            }
        }
        None => WorkItemTemplateValues::empty(),
    }
}

fn single_pass_replace(template: &str, placeholders: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while !rest.is_empty() {
        let next = placeholders
            .iter()
            .filter_map(|(pat, val)| rest.find(pat).map(|i| (i, *pat, *val)))
            .min_by_key(|(i, _, _)| *i);
        if let Some((idx, pat, val)) = next {
            out.push_str(&rest[..idx]);
            out.push_str(val);
            rest = &rest[idx + pat.len()..];
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

/// Renders placeholders for a **Markdown** destination (change-request
/// body): the title keeps HTML escaping.
pub(super) fn render_work_item_placeholders(
    template: &str,
    origin: Option<&crate::intake::RunWorkOrigin>,
) -> String {
    let values = work_item_template_values(origin);
    let placeholders: [(&str, &str); 4] = [
        ("{{work_item.title}}", &values.title_markdown),
        ("{{work_item.url}}", &values.url),
        ("{{work_item.issue_number}}", &values.issue_number),
        ("{{work_item.close_keyword}}", &values.close_keyword),
    ];
    single_pass_replace(template, &placeholders)
}

/// Renders placeholders for a **plain-text** destination (change-request
/// title): the title keeps no HTML entities, which GitHub would display
/// literally in a title (#411).
pub(super) fn render_work_item_title_placeholders(
    template: &str,
    origin: Option<&crate::intake::RunWorkOrigin>,
) -> String {
    let values = work_item_template_values(origin);
    let placeholders: [(&str, &str); 4] = [
        ("{{work_item.title}}", &values.title_plain),
        ("{{work_item.url}}", &values.url),
        ("{{work_item.issue_number}}", &values.issue_number),
        ("{{work_item.close_keyword}}", &values.close_keyword),
    ];
    single_pass_replace(template, &placeholders)
}

pub(super) fn render_prompt_template(template: &str, claimed: &ClaimedTask) -> String {
    let feedback_raw = claimed
        .task
        .input_json
        .get("approval_feedback")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let feedback_section = if feedback_raw.is_empty() {
        String::new()
    } else {
        format!("\n\nReviewer feedback on previous plan:\n{feedback_raw}")
    };
    let values = work_item_template_values(claimed.run.origin.as_ref());
    // Single pass over the template: substituted values are never
    // re-scanned, so a literal placeholder inside run.prompt, feedback, or
    // work item title cannot be expanded a second time.
    let workflow_sha = claimed.run.workflow_sha256.as_str();
    let placeholders: [(&str, &str); 8] = [
        ("{{run.workflow_sha256}}", workflow_sha),
        ("{{run.prompt}}", &claimed.run.prompt),
        ("{{input.approval_feedback_section}}", &feedback_section),
        ("{{input.approval_feedback}}", feedback_raw),
        ("{{work_item.title}}", &values.title_prompt),
        ("{{work_item.url}}", &values.url),
        ("{{work_item.issue_number}}", &values.issue_number),
        ("{{work_item.close_keyword}}", &values.close_keyword),
    ];
    single_pass_replace(template, &placeholders)
}
