use crate::ast::{
    ChoiceCondition, ChoiceState, CommandAction, FACTORY_MAX_OUTPUT_BYTES, GitPublishAction,
    NetworkPolicy, OmpYoloAction, OutputByteLimit, PassState, SUPPORTED_VERSION, StateDef,
    TaskAction, TaskState, WaitForApprovalState, WorkflowDef, WorkspaceAccess,
};
use crate::error::DslError;
use crate::mcp::{MAX_MCP_ALLOWED_TOOLS, McpServerRef};
use crate::task_error_code::{ERROR_CODE_WILDCARD, TaskErrorCode};
use std::collections::{BTreeSet, VecDeque};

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

/// Validates the `mcp_servers` list of an `omp_yolo` step, appending issues.
pub fn validate_task_mcp_servers(
    state_name: &str,
    mcp_servers: &[McpServerRef],
    network: NetworkPolicy,
    issues: &mut Vec<String>,
) {
    if mcp_servers.len() > MAX_TASK_MCP_SERVERS {
        issues.push(format!(
            "state `{state_name}`: omp_yolo.mcp_servers has {} entries (maximum {MAX_TASK_MCP_SERVERS})",
            mcp_servers.len()
        ));
    }
    if !mcp_servers.is_empty() && network == NetworkPolicy::Disabled {
        issues.push(format!(
            "state `{state_name}`: omp_yolo.mcp_servers requires network: enabled (remote MCP servers are unreachable with network: disabled)"
        ));
    }
    let mut seen_servers = BTreeSet::new();
    for server in mcp_servers {
        let name = server.name();
        if !crate::mcp::validate_mcp_server_name(name) {
            issues.push(format!(
                "state `{state_name}`: omp_yolo.mcp_servers server name `{name}` is not a valid MCP server name"
            ));
        }
        if !seen_servers.insert(name.to_owned()) {
            issues.push(format!(
                "state `{state_name}`: omp_yolo.mcp_servers has duplicate server name `{name}`"
            ));
        }
        if let Some(tools) = server.allowed_tools() {
            if tools.is_empty() {
                issues.push(format!(
                    "state `{state_name}`: omp_yolo.mcp_servers server `{name}` allowed_tools must not be empty (omit it to inherit the binding ceiling)"
                ));
            }
            if tools.len() > MAX_MCP_ALLOWED_TOOLS {
                issues.push(format!(
                    "state `{state_name}`: omp_yolo.mcp_servers server `{name}` allowed_tools has {} entries (maximum {MAX_MCP_ALLOWED_TOOLS})",
                    tools.len()
                ));
            }
            let mut seen_tools = BTreeSet::new();
            for tool in tools {
                if !crate::mcp::validate_mcp_tool_name(tool) {
                    issues.push(format!(
                        "state `{state_name}`: omp_yolo.mcp_servers server `{name}` allowed_tools entry `{tool}` is not a valid MCP tool name"
                    ));
                }
                if !seen_tools.insert(tool.clone()) {
                    issues.push(format!(
                        "state `{state_name}`: omp_yolo.mcp_servers server `{name}` allowed_tools has duplicate tool `{tool}`"
                    ));
                }
            }
        }
    }
}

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
    validate_artifact_wiring(def, &mut issues);

    if def.states.contains_key(&def.start_at) {
        validate_graph_reachability(def, &mut issues);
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

fn validate_error_equals(
    state_name: &str,
    field: &str,
    patterns: &[String],
    issues: &mut Vec<String>,
) {
    for pattern in patterns {
        if pattern == ERROR_CODE_WILDCARD {
            continue;
        }
        if pattern.trim().is_empty()
            || pattern.len() > MAX_ERROR_PATTERN_LEN
            || pattern.contains('\0')
            || pattern.chars().any(char::is_control)
        {
            issues.push(format!(
                "state `{state_name}`: `{field}` entries must be non-empty, <= {MAX_ERROR_PATTERN_LEN} bytes, and control/NUL-free"
            ));
            continue;
        }
        if TaskErrorCode::parse(pattern).is_none() {
            match TaskErrorCode::suggest(pattern) {
                Some(code) => issues.push(format!(
                    "state `{state_name}`: `{field}` entry `{pattern}` is not a known error code; did you mean `{}`?",
                    code.name()
                )),
                None => issues.push(format!(
                    "state `{state_name}`: `{field}` entry `{pattern}` is not a known error code"
                )),
            }
        }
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
        StateDef::Task(task) => validate_task_state(name, task, def, issues),
        StateDef::WaitForApproval(wait) => validate_wait_state(name, wait, def, issues),
        StateDef::Choice(choice) => validate_choice_state(name, choice, def, issues),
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

fn validate_task_state(name: &str, task: &TaskState, def: &WorkflowDef, issues: &mut Vec<String>) {
    validate_transition(name, task.next.as_deref(), task.end, def, issues);
    validate_task_action(name, &task.action, issues);

    if task.retry.len() > MAX_RETRY_RULES {
        issues.push(format!(
            "state `{name}`: retry has {} rules (maximum {MAX_RETRY_RULES})",
            task.retry.len()
        ));
    }
    for (idx, rule) in task.retry.iter().enumerate() {
        if rule.error_equals.is_empty() {
            issues.push(format!(
                "state `{name}`: retry[{idx}].error_equals must not be empty"
            ));
        }
        validate_error_equals(
            name,
            &format!("retry[{idx}].error_equals"),
            &rule.error_equals,
            issues,
        );
        if rule.max_attempts == 0 || rule.max_attempts > 20 {
            issues.push(format!(
                "state `{name}`: retry[{idx}].max_attempts must be in 1..=20"
            ));
        }
        if rule.initial_interval_secs == 0
            || rule.max_interval_secs < rule.initial_interval_secs
            || rule.max_interval_secs > MAX_INTERVAL_SECS
        {
            issues.push(format!(
                "state `{name}`: retry[{idx}] must have 0 < initial_interval_secs <= max_interval_secs <= {MAX_INTERVAL_SECS}"
            ));
        }
        if !rule.backoff_rate.is_finite() || rule.backoff_rate < 1.0 || rule.backoff_rate > 10.0 {
            issues.push(format!(
                "state `{name}`: retry[{idx}].backoff_rate must be finite in 1.0..=10.0"
            ));
        }
    }

    if task.catch.len() > MAX_CATCH_RULES {
        issues.push(format!(
            "state `{name}`: catch has {} rules (maximum {MAX_CATCH_RULES})",
            task.catch.len()
        ));
    }
    for (idx, rule) in task.catch.iter().enumerate() {
        if rule.error_equals.is_empty() {
            issues.push(format!(
                "state `{name}`: catch[{idx}].error_equals must not be empty"
            ));
        }
        validate_error_equals(
            name,
            &format!("catch[{idx}].error_equals"),
            &rule.error_equals,
            issues,
        );
        validate_target_exists(name, "catch.next", &rule.next, def, issues);
        if let Some(ref path) = rule.failure_artifact {
            validate_relative_artifact_path(
                name,
                &format!("catch[{idx}].failure_artifact"),
                path,
                issues,
            );
        }
    }
}

/// The provider kind explicitly named by a `<provider>/<model>` selector,
/// with a non-empty model remainder (`openrouter/<vendor>/<model>` keeps
/// the full remainder as the model id). `gemini` aliases `google`.
/// Bare ids and fuzzy vendor prefixes (`meta/…`) name no provider: a saved
/// workflow must not silently bill whichever connection happens to be
/// bound at dispatch, so validation rejects them (see
/// [`validate_task_action`]).
#[must_use]
pub fn explicit_model_provider(model: &str) -> Option<&'static str> {
    let (prefix, rest) = model.split_once('/')?;
    if rest.trim().is_empty() {
        return None;
    }
    match prefix {
        "anthropic" => Some("anthropic"),
        "openai" => Some("openai"),
        "openrouter" => Some("openrouter"),
        "google" | "gemini" => Some("google"),
        "bedrock" => Some("bedrock"),
        _ => None,
    }
}

/// A pin must be a well-formed provider ref, and when the model selector
/// names an explicit provider (`<provider>/<model>`), the pin's kind must
/// be that provider — pinning an `OpenRouter` connection for a `Bedrock` model
/// could only ever fail at dispatch, so reject it here.
fn validate_llm_provider_ref(name: &str, model: &str, pin: &str, issues: &mut Vec<String>) {
    let Some(pin_kind) = crate::ast::llm_provider_ref_kind(pin) else {
        issues.push(format!(
            "state `{name}`: omp_yolo.llm_provider_ref `{pin}` must look like \
             `<kind>-<12 hex>` (the provider ref from GET /v1/llm-providers)"
        ));
        return;
    };
    let model_kind = explicit_model_provider(model);
    if let Some(model_kind) = model_kind
        && model_kind != pin_kind
    {
        issues.push(format!(
            "state `{name}`: omp_yolo.llm_provider_ref kind `{pin_kind}` does not match \
             omp_yolo.model provider `{model_kind}`"
        ));
    }
}

fn validate_omp_yolo_action(name: &str, action: &OmpYoloAction, issues: &mut Vec<String>) {
    let OmpYoloAction {
        prompt,
        model,
        llm_provider_ref,
        skills,
        mcp_servers,
        network,
        workspace,
        publish_revision,
        output_schema,
        inputs,
        outputs,
        ..
    } = action;
    validate_task_mcp_servers(name, mcp_servers, *network, issues);
    if *network == NetworkPolicy::Disabled {
        issues.push(format!(
            "state `{name}`: omp_yolo requires network: enabled (the model is unreachable with network: disabled)"
        ));
    }
    if *publish_revision && *workspace == WorkspaceAccess::ReadOnly {
        issues.push(format!(
            "state `{name}`: publish_revision: true requires workspace: writable_worktree (a read-only workspace has nothing to publish)"
        ));
    }
    validate_text(name, "omp_yolo.prompt", prompt, issues);
    validate_text(name, "omp_yolo.model", model, issues);
    if explicit_model_provider(model).is_none() {
        issues.push(format!(
            "state `{name}`: omp_yolo.model `{model}` must name an explicit \
                 provider as `<provider>/<model>` (anthropic, openai, openrouter, \
                 google/gemini, or bedrock), e.g. `openrouter/meta/muse-ember-1.1`; \
                 bare or fuzzy selectors would bill whichever LLM provider \
                 connection is bound at dispatch"
        ));
    }
    if let Some(pin) = llm_provider_ref {
        validate_llm_provider_ref(name, model, pin, issues);
    }
    if let Some(skill_names) = skills {
        validate_task_skills(name, skill_names, issues);
    }
    if let Some(schema) = output_schema {
        validate_text(name, "omp_yolo.output_schema", schema, issues);
    }
    validate_artifact_paths(name, "inputs", inputs, issues);
    validate_artifact_paths(name, "outputs", outputs, issues);
}

fn validate_task_action(name: &str, action: &TaskAction, issues: &mut Vec<String>) {
    match action {
        TaskAction::OmpYolo(action) => validate_omp_yolo_action(name, action, issues),
        TaskAction::Command(CommandAction {
            argv,
            env,
            workspace,
            publish_revision,
            inputs,
            outputs,
            ..
        }) => {
            if argv.len() > MAX_ARGV_LEN {
                issues.push(format!(
                    "state `{name}`: command.argv exceeds maximum {MAX_ARGV_LEN} arguments"
                ));
            }
            for arg in argv {
                if arg.contains('\0') {
                    issues.push(format!(
                        "state `{name}`: command.argv entries must be NUL-free"
                    ));
                }
            }
            if *publish_revision && *workspace == WorkspaceAccess::ReadOnly {
                issues.push(format!(
                    "state `{name}`: publish_revision: true requires workspace: writable_worktree (a read-only workspace has nothing to publish)"
                ));
            }
            crate::env::validate_command_env(name, env, issues);
            validate_artifact_paths(name, "inputs", inputs, issues);
            validate_artifact_paths(name, "outputs", outputs, issues);
        }
        TaskAction::GitPublish(GitPublishAction {
            change_request_base,
            change_request_title,
            change_request_body,
            ..
        }) => {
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
    }
}

fn validate_task_skills(state_name: &str, skills: &[String], issues: &mut Vec<String>) {
    if skills.len() > MAX_TASK_SKILLS {
        issues.push(format!(
            "state `{state_name}`: omp_yolo.skills has {} entries (maximum {MAX_TASK_SKILLS})",
            skills.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for skill_name in skills {
        if !crate::ast::is_valid_skill_name(skill_name) {
            issues.push(format!(
                "state `{state_name}`: omp_yolo.skills entry `{skill_name}` is not a valid \
                 skill name (1..={} ASCII letters, digits, '-', '_' or '.')",
                crate::ast::MAX_SKILL_NAME_LEN
            ));
        } else if !seen.insert(skill_name.as_str()) {
            issues.push(format!(
                "state `{state_name}`: omp_yolo.skills contains duplicate skill `{skill_name}`"
            ));
        }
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

/// Cross-checks artifact wiring: every `inputs` entry and every
/// `wait_for_approval.plan_artifact` must be produced by some state
/// (`outputs` or a catch `failure_artifact`), and a task with
/// `require_approval_binding: true` must be the `on_approve` target of
/// some approval gate (the only path that carries the binding).
fn validate_artifact_wiring(def: &WorkflowDef, issues: &mut Vec<String>) {
    let mut produced = BTreeSet::new();
    let mut approved_targets = BTreeSet::new();
    for state in def.states.values() {
        match state {
            StateDef::Task(task) => {
                let outputs: &[String] = match &task.action {
                    TaskAction::OmpYolo(action) => &action.outputs,
                    TaskAction::Command(action) => &action.outputs,
                    TaskAction::GitPublish(_) => &[],
                };
                produced.extend(outputs.iter().map(String::as_str));
                for rule in &task.catch {
                    if let Some(path) = &rule.failure_artifact {
                        produced.insert(path.as_str());
                    }
                }
            }
            StateDef::WaitForApproval(wait) => {
                approved_targets.insert(wait.on_approve.as_str());
            }
            StateDef::Choice(_) | StateDef::Pass(_) | StateDef::Succeed(_) | StateDef::Fail(_) => {}
        }
    }
    for (name, state) in &def.states {
        match state {
            StateDef::Task(task) => {
                let inputs: &[String] = match &task.action {
                    TaskAction::OmpYolo(action) => &action.inputs,
                    TaskAction::Command(action) => &action.inputs,
                    TaskAction::GitPublish(_) => &[],
                };
                for path in inputs {
                    if is_valid_relative_artifact_path(path)
                        && !produced.contains(path.as_str())
                    {
                        issues.push(format!(
                            "state `{name}`: `inputs` entry `{path}` is never produced by any state's `outputs` or catch `failure_artifact`"
                        ));
                    }
                }
                if let TaskAction::OmpYolo(action) = &task.action
                    && action.require_approval_binding
                    && !approved_targets.contains(name.as_str())
                {
                    issues.push(format!(
                        "state `{name}`: `require_approval_binding: true` needs an approval gate whose `on_approve` targets this state (no other path carries the binding)"
                    ));
                }
            }
            StateDef::WaitForApproval(wait)
                if is_valid_relative_artifact_path(&wait.plan_artifact)
                    && !produced.contains(wait.plan_artifact.as_str()) =>
            {
                issues.push(format!(
                    "state `{name}`: `plan_artifact` `{}` is never produced by any state's `outputs` or catch `failure_artifact`",
                    wait.plan_artifact
                ));
            }
            StateDef::WaitForApproval(_)
            | StateDef::Choice(_)
            | StateDef::Pass(_)
            | StateDef::Succeed(_)
            | StateDef::Fail(_) => {}
        }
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

fn validate_choice_state(
    name: &str,
    choice: &ChoiceState,
    def: &WorkflowDef,
    issues: &mut Vec<String>,
) {
    if choice.choices.is_empty() {
        issues.push(format!(
            "state `{name}`: choice must have at least one rule"
        ));
    } else if choice.choices.len() > MAX_CHOICE_RULES {
        issues.push(format!(
            "state `{name}`: choice has {} rules (maximum {MAX_CHOICE_RULES})",
            choice.choices.len()
        ));
    }
    for rule in &choice.choices {
        validate_target_exists(name, "choices.next", &rule.next, def, issues);
        validate_condition(name, &rule.condition, 1, issues);
    }
    if let Some(ref default_target) = choice.default {
        validate_target_exists(name, "default", default_target, def, issues);
    }
}

fn validate_condition(
    state_name: &str,
    cond: &ChoiceCondition,
    depth: usize,
    issues: &mut Vec<String>,
) {
    if depth > MAX_CHOICE_DEPTH {
        issues.push(format!(
            "state `{state_name}`: choice condition exceeds max nesting depth {MAX_CHOICE_DEPTH}"
        ));
        return;
    }
    match cond {
        ChoiceCondition::And(children) | ChoiceCondition::Or(children) => {
            if children.is_empty() || children.len() > MAX_CHILDREN {
                issues.push(format!(
                    "state `{state_name}`: boolean combinator must have 1..={MAX_CHILDREN} children"
                ));
            }
            for child in children {
                validate_condition(state_name, child, depth + 1, issues);
            }
        }
        ChoiceCondition::Not(inner) => {
            validate_condition(state_name, inner, depth + 1, issues);
        }
        ChoiceCondition::StringEquals { variable, .. }
        | ChoiceCondition::BooleanEquals { variable, .. }
        | ChoiceCondition::IsPresent { variable, .. } => {
            validate_json_path(state_name, variable, issues);
        }
        ChoiceCondition::NumericEquals { variable, value }
        | ChoiceCondition::NumericLessThan { variable, value }
        | ChoiceCondition::NumericGreaterThan { variable, value } => {
            validate_json_path(state_name, variable, issues);
            if !value.is_finite() {
                issues.push(format!(
                    "state `{state_name}`: numeric comparison value must be finite"
                ));
            }
        }
    }
}

fn validate_json_path(state_name: &str, variable: &str, issues: &mut Vec<String>) {
    // `stdout` is deliberately withheld from Choice inputs at run time
    // (`build_transition_input` in factory-core), so a condition on it
    // can never match; point the author at fields that are provided.
    if variable == "$.stdout" || variable.starts_with("$.stdout.") {
        issues.push(format!(
            "state `{state_name}`: choice variable `{variable}` reads `stdout`, which is never provided to Choice states (use `$.exit_code` or `$.structured_output.*` instead)"
        ));
        return;
    }
    let valid = variable == "$"
        || variable.strip_prefix("$.").is_some_and(|rest| {
            !rest.is_empty()
                && rest.split('.').all(|seg| {
                    !seg.is_empty()
                        && seg
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
        });
    if !valid {
        issues.push(format!(
            "state `{state_name}`: invalid variable path `{variable}` (expected `$` or `$.field.subfield`)"
        ));
    }
}

fn validate_pass_state(name: &str, pass: &PassState, def: &WorkflowDef, issues: &mut Vec<String>) {
    validate_transition(name, pass.next.as_deref(), pass.end, def, issues);
}

fn validate_graph_reachability(def: &WorkflowDef, issues: &mut Vec<String>) {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut reached_terminal = false;

    visited.insert(def.start_at.as_str());
    queue.push_back(def.start_at.as_str());

    while let Some(curr) = queue.pop_front() {
        let Some(state) = def.states.get(curr) else {
            continue;
        };
        if state.is_terminal() {
            reached_terminal = true;
        }
        for neighbor in outgoing_targets(state) {
            if def.states.contains_key(neighbor) && visited.insert(neighbor) {
                queue.push_back(neighbor);
            }
        }
    }

    for state_name in def.states.keys() {
        if !visited.contains(state_name.as_str()) {
            issues.push(format!(
                "state `{state_name}` is unreachable from `{}`",
                def.start_at
            ));
        }
    }

    if !reached_terminal {
        issues.push(
            "workflow has no reachable terminal state (`succeed`, `fail`, or `end: true`)"
                .to_owned(),
        );
    }

    // Trap-cycle check: every reachable non-terminal state must be able
    // to reach a terminal state (reverse BFS from reachable terminals).
    let can_reach_terminal: BTreeSet<&str> = {
        let mut reverse: std::collections::BTreeMap<&str, Vec<&str>> =
            std::collections::BTreeMap::new();
        for name in &visited {
            if let Some(state) = def.states.get(*name) {
                for next in outgoing_targets(state) {
                    if visited.contains(next) {
                        reverse.entry(next).or_default().push(*name);
                    }
                }
            }
        }
        let mut good = BTreeSet::new();
        let mut queue = VecDeque::new();
        for name in &visited {
            if def.states.get(*name).is_some_and(StateDef::is_terminal) && good.insert(*name) {
                queue.push_back(*name);
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(preds) = reverse.get(curr) {
                for pred in preds {
                    if good.insert(*pred) {
                        queue.push_back(*pred);
                    }
                }
            }
        }
        good
    };
    for state_name in &visited {
        let Some(state) = def.states.get(*state_name) else {
            continue;
        };
        if !state.is_terminal() && !can_reach_terminal.contains(*state_name) {
            issues.push(format!(
                "state `{state_name}` is trapped in a cycle with no path to a terminal state"
            ));
        }
    }
}

/// All possible successors, in declaration order (normal path before fallback paths).
#[must_use]
pub fn outgoing_targets(state: &StateDef) -> Vec<&str> {
    match state {
        StateDef::Task(t) => {
            let mut out = Vec::new();
            if let Some(ref next) = t.next {
                out.push(next.as_str());
            }
            for catch in &t.catch {
                out.push(catch.next.as_str());
            }
            out
        }
        StateDef::WaitForApproval(w) => vec![w.on_approve.as_str(), w.on_reject.as_str()],
        StateDef::Choice(c) => {
            let mut out: Vec<&str> = c.choices.iter().map(|r| r.next.as_str()).collect();
            if let Some(ref default) = c.default {
                out.push(default.as_str());
            }
            out
        }
        StateDef::Pass(p) => p.next.as_deref().into_iter().collect(),
        StateDef::Succeed(_) | StateDef::Fail(_) => Vec::new(),
    }
}
