use crate::ast::{
    CommandAction, NetworkPolicy, OmpYoloAction, TaskAction, TaskState, WorkflowDef,
    WorkspaceAccess,
};
use crate::mcp::{MAX_MCP_ALLOWED_TOOLS, McpServerRef};
use crate::task_error_code::{ERROR_CODE_WILDCARD, TaskErrorCode};
use std::collections::BTreeSet;

use super::{
    MAX_ARGV_LEN, MAX_CATCH_RULES, MAX_ERROR_PATTERN_LEN, MAX_INTERVAL_SECS, MAX_RETRY_RULES,
    MAX_TASK_MCP_SERVERS, MAX_TASK_SKILLS, git_publish::validate_git_publish_action,
    validate_artifact_paths, validate_relative_artifact_path, validate_target_exists,
    validate_text, validate_transition,
};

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

pub(super) fn validate_task_state(
    name: &str,
    task: &TaskState,
    def: &WorkflowDef,
    issues: &mut Vec<String>,
) {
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
            false,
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
            true,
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

fn validate_error_equals(
    state_name: &str,
    field: &str,
    patterns: &[String],
    catch: bool,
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
        match TaskErrorCode::parse(pattern) {
            None => match TaskErrorCode::suggest(pattern) {
                Some(code) => issues.push(format!(
                    "state `{state_name}`: `{field}` entry `{pattern}` is not a known error code; did you mean `{}`?",
                    code.name()
                )),
                None => issues.push(format!(
                    "state `{state_name}`: `{field}` entry `{pattern}` is not a known error code"
                )),
            },
            Some(code) => {
                let reachable = if catch {
                    code.catchable()
                } else {
                    code.retryable()
                };
                if !reachable {
                    let position = if catch { "catch" } else { "retry" };
                    issues.push(format!(
                        "state `{state_name}`: `{field}` entry `{pattern}` is a known error \
                         code but can never reach a `{position}` rule"
                    ));
                }
            }
        }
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
    crate::placeholder::validate_placeholders(
        name,
        "omp_yolo.prompt",
        prompt,
        crate::placeholder::PROMPT_PLACEHOLDERS,
        issues,
    );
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
        crate::output_schema::validate_output_schema(name, schema, issues);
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
        TaskAction::GitPublish(action) => validate_git_publish_action(name, action, issues),
    }
}

fn validate_task_skills(state_name: &str, skills: &[String], issues: &mut Vec<String>) {
    if skills.len() > MAX_TASK_SKILLS {
        issues.push(format!(
            "state `{state_name}`: omp_yolo.skills has {} entries (maximum {MAX_TASK_SKILLS})",
            skills.len()
        ));
    }
    let mut seen = BTreeSet::new();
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
