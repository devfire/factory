mod choice;
mod git_publish;
mod graph;
mod task;

use crate::ast::{
    CommandAction, FACTORY_MAX_OUTPUT_BYTES, OmpYoloAction, OutputByteLimit, PassState,
    SUPPORTED_VERSION, StateDef, TaskAction, WaitForApprovalState, WorkflowDef,
};
use crate::error::DslError;
use std::collections::BTreeSet;

pub use git_publish::{
    is_valid_branch, is_valid_change_request_body, is_valid_change_request_title,
};
pub use graph::outgoing_targets;
pub use task::{explicit_model_provider, validate_task_mcp_servers};

pub const MAX_STATES: usize = 128;
pub const MAX_NAME_LEN: usize = 128;
/// Maximum byte length of a workflow state name.
pub const MAX_STATE_NAME_LEN: usize = 64;
pub const MAX_INTERVAL_SECS: u64 = 86_400;
pub const MAX_TIMEOUT_SECS: u64 = 604_800;
pub const MAX_TEXT_LEN: usize = 16_384;
/// Maximum length, in characters, of a `git_publish` change-request title.
pub const MAX_CHANGE_REQUEST_TITLE_LEN: usize = 200;
pub const MAX_CHILDREN: usize = 32;
pub const MAX_ERROR_PATTERN_LEN: usize = 128;
pub const MAX_CHOICE_DEPTH: usize = 8;
pub const MAX_CHOICE_RULES: usize = 32;
pub const MAX_RETRY_RULES: usize = 8;
pub const MAX_CATCH_RULES: usize = 8;
pub const MAX_ARTIFACT_REFS: usize = 32;
pub const MAX_ARGV_LEN: usize = 64;
pub const MAX_BRANCH_NAME_LEN: usize = 256;
pub const MAX_ARTIFACT_PATH_LEN: usize = 256;
/// Maximum number of skill names one `omp_yolo` task may reference.
pub const MAX_TASK_SKILLS: usize = 64;
/// Maximum number of MCP servers one `omp_yolo` task may reference.
pub const MAX_TASK_MCP_SERVERS: usize = 16;

/// Most trace destinations a tenant holds, so the most a workflow can name.
pub const MAX_TRACE_DESTINATIONS: usize = 8;
/// Maximum length, in characters, of a trace destination name.
pub const MAX_TRACE_DESTINATION_NAME_CHARS: usize = 64;

/// Whether `name` is a slug a trace destination can have:
/// `^[a-z0-9][a-z0-9_-]{0,63}$`.
#[must_use]
pub fn is_trace_destination_name(name: &str) -> bool {
    let is_alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= MAX_TRACE_DESTINATION_NAME_CHARS
        && name.bytes().next().is_some_and(is_alphanumeric)
        && name
            .bytes()
            .all(|b| is_alphanumeric(b) || b == b'-' || b == b'_')
}

/// Validates the workflow's `trace_destinations`, appending issues.
fn validate_trace_destinations(names: &[String], issues: &mut Vec<String>) {
    if names.len() > MAX_TRACE_DESTINATIONS {
        issues.push(format!(
            "trace_destinations has {} entries (maximum {MAX_TRACE_DESTINATIONS})",
            names.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for name in names {
        if !is_trace_destination_name(name) {
            issues.push(format!(
                "trace_destinations name {name:?} must be 1 to {MAX_TRACE_DESTINATION_NAME_CHARS} lowercase letters, digits, `-` or `_`, starting with a letter or digit"
            ));
        }
        if !seen.insert(name) {
            issues.push(format!("trace_destinations names {name:?} more than once"));
        }
    }
}

/// Validates a parsed [`WorkflowDef`] for schema version, bounds, safety, and graph soundness.
///
/// # Errors
///
/// Returns [`DslError::UnsupportedVersion`] when `def.version` is not the supported
/// schema version, or [`DslError::Validation`] listing every collected issue when
/// names, state bounds, transitions, task/choice/wait constraints, artifact paths,
/// or graph reachability are invalid.
pub fn validate(def: &WorkflowDef) -> Result<(), DslError> {
    validate_inner(def, true)
}

/// Validates a parsed [`WorkflowDef`] that was already accepted when it was
/// written (a historical run snapshot, an older revision): every rule still
/// applies except harness output-limit *completeness* — definitions
/// persisted before output limits became mandatory have no
/// `max_output_bytes` and must remain readable, though saving them back
/// requires setting limits. Specified values are still range-checked.
///
/// # Errors
///
/// Returns the same errors as [`validate`].
pub fn validate_existing(def: &WorkflowDef) -> Result<(), DslError> {
    validate_inner(def, false)
}

fn validate_inner(def: &WorkflowDef, require_output_limits: bool) -> Result<(), DslError> {
    if def.version != SUPPORTED_VERSION {
        return Err(DslError::UnsupportedVersion {
            version: def.version.clone(),
            expected: SUPPORTED_VERSION.to_owned(),
        });
    }

    let mut issues = Vec::new();
    validate_name("workflow name", &def.name, &mut issues);
    validate_output_limits(def, &mut issues, require_output_limits);
    validate_trace_destinations(&def.trace_destinations, &mut issues);

    if def.states.is_empty() {
        issues.push("workflow must define at least one state".to_owned());
    } else if def.states.len() > MAX_STATES {
        issues.push(format!(
            "workflow defines {} states (maximum {MAX_STATES})",
            def.states.len()
        ));
    }

    if !def.states.contains_key(&def.start_at) {
        issues.push(format!(
            "start_at `{}` does not match any defined state",
            def.start_at
        ));
    }

    for (name, state) in &def.states {
        validate_state_name(name, &mut issues);
        validate_state(name, state, def, &mut issues);
    }
    crate::artifact_wiring::validate_artifact_wiring(def, &mut issues);

    if def.states.contains_key(&def.start_at) {
        graph::validate_graph_reachability(def, &mut issues);
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(DslError::Validation { issues })
    }
}

/// Validates the harness output limits: when `require_output_limits` holds,
/// every `omp_yolo`/`command` task must have an effective limit (either its
/// own `max_output_bytes` or the workflow `default_max_output_bytes`, since
/// there is no factory default); every specified value must be in
/// `1..=FACTORY_MAX_OUTPUT_BYTES`.
fn validate_output_limits(
    def: &WorkflowDef,
    issues: &mut Vec<String>,
    require_output_limits: bool,
) {
    if let Some(default) = def.default_max_output_bytes {
        validate_output_limit_value("workflow default_max_output_bytes", default, issues);
    }
    for (name, state) in &def.states {
        if let StateDef::Task(task) = state {
            match &task.action {
                TaskAction::OmpYolo(OmpYoloAction {
                    max_output_bytes, ..
                })
                | TaskAction::Command(CommandAction {
                    max_output_bytes, ..
                }) => {
                    if let Some(value) = *max_output_bytes {
                        validate_output_limit_value(
                            &format!("state `{name}` max_output_bytes"),
                            value,
                            issues,
                        );
                    } else if require_output_limits && def.default_max_output_bytes.is_none() {
                        issues.push(format!(
                            "state `{name}`: max_output_bytes must be set on the step or as \
                             workflow default_max_output_bytes (no factory default)"
                        ));
                    }
                }
                TaskAction::GitPublish(_) => {}
            }
        }
    }
}

fn validate_output_limit_value(label: &str, value: u64, issues: &mut Vec<String>) {
    if OutputByteLimit::try_new(value).is_none() {
        issues.push(format!(
            "{label} must be in 1..={FACTORY_MAX_OUTPUT_BYTES} bytes (factory maximum)"
        ));
    }
}

fn validate_text(state_name: &str, field: &str, value: &str, issues: &mut Vec<String>) {
    if value.trim().is_empty() || value.len() > MAX_TEXT_LEN || value.contains('\0') {
        issues.push(format!(
            "state `{state_name}`: `{field}` must be non-empty, <= {MAX_TEXT_LEN} bytes, and NUL-free"
        ));
    }
}

fn validate_name(label: &str, value: &str, issues: &mut Vec<String>) {
    if value.trim().is_empty() || value.len() > MAX_NAME_LEN {
        issues.push(format!("{label} must be 1..={MAX_NAME_LEN} bytes"));
    }
    if value.chars().any(char::is_control) {
        issues.push(format!("{label} must not contain control characters"));
    }
}

/// Returns whether `name` is a valid workflow state name
/// (`[a-zA-Z0-9_-]`, 1..=[`MAX_STATE_NAME_LEN`] bytes).
#[must_use]
pub fn is_valid_state_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_STATE_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_state_name(name: &str, issues: &mut Vec<String>) {
    if name.is_empty() || name.len() > MAX_STATE_NAME_LEN {
        issues.push(format!(
            "state name `{name}` must be 1..={MAX_STATE_NAME_LEN} bytes"
        ));
        return;
    }
    if !is_valid_state_name(name) {
        issues.push(format!(
            "state name `{name}` may only contain ASCII alphanumeric, `_`, or `-`"
        ));
    }
}

fn validate_state(name: &str, state: &StateDef, def: &WorkflowDef, issues: &mut Vec<String>) {
    match state {
        StateDef::Task(task) => task::validate_task_state(name, task, def, issues),
        StateDef::WaitForApproval(wait) => validate_wait_state(name, wait, def, issues),
        StateDef::Choice(choice) => choice::validate_choice_state(name, choice, def, issues),
        StateDef::Pass(pass) => validate_pass_state(name, pass, def, issues),
        StateDef::Succeed(_) => {}
        StateDef::Fail(fail) => {
            if fail.error_code.trim().is_empty() || fail.error_code.len() > MAX_NAME_LEN {
                issues.push(format!(
                    "state `{name}`: fail.error_code must be 1..={MAX_NAME_LEN} bytes"
                ));
            }
            if fail.error_code.chars().any(char::is_control) {
                issues.push(format!(
                    "state `{name}`: fail.error_code must not contain control characters"
                ));
            }
            validate_text(name, "fail.cause", &fail.cause, issues);
        }
    }
}

fn validate_transition(
    state_name: &str,
    next: Option<&str>,
    end: bool,
    def: &WorkflowDef,
    issues: &mut Vec<String>,
) {
    match (next, end) {
        (Some(target), false) => validate_target_exists(state_name, "next", target, def, issues),
        (None, true) => {}
        (Some(_), true) => issues.push(format!(
            "state `{state_name}` cannot set both `next` and `end: true`"
        )),
        (None, false) => issues.push(format!(
            "state `{state_name}` must set either `next` or `end: true`"
        )),
    }
}

fn validate_target_exists(
    state_name: &str,
    field: &str,
    target: &str,
    def: &WorkflowDef,
    issues: &mut Vec<String>,
) {
    if !def.states.contains_key(target) {
        issues.push(format!(
            "state `{state_name}`: `{field}` references unknown state `{target}`"
        ));
    }
}

fn validate_artifact_paths(
    state_name: &str,
    field: &str,
    paths: &[String],
    issues: &mut Vec<String>,
) {
    if paths.len() > MAX_ARTIFACT_REFS {
        issues.push(format!(
            "state `{state_name}`: `{field}` has {} entries (maximum {MAX_ARTIFACT_REFS})",
            paths.len()
        ));
    }
    for path in paths {
        validate_relative_artifact_path(state_name, field, path, issues);
    }
}

/// Returns whether `path` is a valid relative artifact path (non-empty,
/// `<= MAX_ARTIFACT_PATH_LEN` bytes, no leading `/`, `\`, NUL, empty segments,
/// `.` or `..`).
#[must_use]
pub fn is_valid_relative_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_ARTIFACT_PATH_LEN
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && !path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn validate_relative_artifact_path(
    state_name: &str,
    field: &str,
    path: &str,
    issues: &mut Vec<String>,
) {
    if !is_valid_relative_artifact_path(path) {
        issues.push(format!(
            "state `{state_name}`: `{field}` contains invalid relative artifact path `{path}`"
        ));
    }
}

fn validate_wait_state(
    name: &str,
    wait: &WaitForApprovalState,
    def: &WorkflowDef,
    issues: &mut Vec<String>,
) {
    validate_text(name, "wait_for_approval.prompt", &wait.prompt, issues);
    validate_relative_artifact_path(name, "plan_artifact", &wait.plan_artifact, issues);
    if wait.timeout_secs == 0 || wait.timeout_secs > MAX_TIMEOUT_SECS {
        issues.push(format!(
            "state `{name}`: wait_for_approval.timeout_secs must be in 1..={MAX_TIMEOUT_SECS}"
        ));
    }
    validate_target_exists(name, "on_approve", &wait.on_approve, def, issues);
    validate_target_exists(name, "on_reject", &wait.on_reject, def, issues);
}

fn validate_pass_state(name: &str, pass: &PassState, def: &WorkflowDef, issues: &mut Vec<String>) {
    validate_transition(name, pass.next.as_deref(), pass.end, def, issues);
}
