use crate::error::{DomainError, RunStoreError};
use crate::identity::AuthContext;
use crate::ids::{ExternalExecutionId, RelativeArtifactPath};
use crate::model::{
    ApprovalBinding, ApprovalStatus, Artifact, ClaimedTask, HarnessCommand, HarnessRequest,
    NetworkAccess, OutputByteLimit, WorkspaceMode,
};
use crate::ports::{ArtifactStore, RunQueryStore};
use factory_dsl::{
    CommandAction, FACTORY_MAX_OUTPUT_BYTES, GitPublishAction, MAX_ENV_VARS, MAX_TEXT_LEN,
    NetworkPolicy, OmpYoloAction, TaskAction, TaskState, WorkspaceAccess,
};
use std::time::Duration;

struct PreparedHarnessAction {
    workspace_mode: WorkspaceMode,
    network_access: NetworkAccess,
    command: HarnessCommand,
    input_files: Vec<(RelativeArtifactPath, Vec<u8>)>,
    expected_output_artifacts: Vec<RelativeArtifactPath>,
    publish_revision_ref: Option<String>,
    change_request: Option<crate::forge::ChangeRequestInput>,
}

/// Resolves the effective harness output cap for a step: the step's own
/// `max_output_bytes` wins, else the workflow `default_max_output_bytes`.
/// There is no factory default, so a step with neither aborts; any value
/// outside `1..=FACTORY_MAX_OUTPUT_BYTES` aborts as well.
fn resolve_max_output_bytes(
    step_value: Option<u64>,
    workflow_default: Option<u64>,
    state_name: &str,
) -> Result<OutputByteLimit, RunStoreError> {
    let invalid = |reason: String| RunStoreError::Domain(DomainError::InvalidWorkflow { reason });
    let effective = step_value.or(workflow_default).ok_or_else(|| {
        invalid(format!(
            "state `{state_name}`: max_output_bytes must be set on the step or as workflow \
             default_max_output_bytes (no factory default)"
        ))
    })?;
    OutputByteLimit::try_new(effective).ok_or_else(|| {
        invalid(format!(
            "state `{state_name}`: max_output_bytes {effective} must be in \
             1..={FACTORY_MAX_OUTPUT_BYTES} bytes (factory maximum)"
        ))
    })
}

/// Builds a [`HarnessRequest`] for a DSL [`TaskState`].
///
/// # Errors
///
/// Returns `RunStoreError::BudgetExceeded` when the run's remaining cost budget is
/// zero, `RunStoreError` when loading/verifying a referenced input or approval-plan
/// artifact fails, `RunStoreError::Domain(DomainError::InvalidWorkflow)` when the
/// step has no `max_output_bytes` and the workflow sets no
/// `default_max_output_bytes` (or the effective value exceeds the factory
/// maximum), and propagates `DomainError` when an expected output artifact
/// path fails `RelativeArtifactPath` validation.
pub async fn build_task_harness_request(
    step_timeout: Duration,
    store: &dyn RunQueryStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    default_max_output_bytes: Option<u64>,
    task_state: &TaskState,
    external_id: &ExternalExecutionId,
) -> Result<HarnessRequest, RunStoreError> {
    let input_commit = claimed
        .input_revision
        .as_ref()
        .map_or(&claimed.run.base_commit_sha, |r| &r.base_commit_sha)
        .clone();
    let input_ref = claimed
        .input_revision
        .as_ref()
        .map(|r| r.revision_ref.clone())
        .filter(|r| r.starts_with("refs/"));

    let prepared = match &task_state.action {
        TaskAction::OmpYolo(action) => {
            prepare_omp_yolo_action(
                step_timeout,
                store,
                artifacts,
                claimed,
                default_max_output_bytes,
                action,
            )
            .await?
        }
        TaskAction::Command(action) => {
            prepare_command_action(artifacts, claimed, default_max_output_bytes, action).await?
        }
        TaskAction::GitPublish(action) => prepare_git_publish_action(claimed, action)?,
    };

    Ok(HarnessRequest {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        tenant_id: claimed.tenant_id,
        external_id: external_id.clone(),
        repo_url: claimed.run.repo_url.clone(),
        // Resolved by the worker, which holds the repository store.
        repository: None,
        requested_by: claimed.run.requested_by.clone(),
        work_origin: claimed.run.origin.clone(),
        base_commit: claimed.run.base_commit_sha.clone(),
        input_commit,
        input_ref,
        workspace_mode: prepared.workspace_mode,
        network_access: prepared.network_access,
        command: prepared.command,
        input_files: prepared.input_files,
        expected_output_artifacts: prepared.expected_output_artifacts,
        publish_revision_ref: prepared.publish_revision_ref,
        change_request: prepared.change_request,
        llm_credentials: Vec::new(),
        mcp_servers: Vec::new(),
        skills: Vec::new(),
    })
}

/// Output ref for one attempt. The lease epoch changes on every claim, so a
/// retry after a pushed but uncommitted attempt cannot collide with it, and a
/// stale worker cannot overwrite the winner. `.` rather than `/` keeps the name
/// clear of a directory/file conflict with an unscoped `<task>` ref.
fn task_publish_ref(claimed: &ClaimedTask, enabled: bool) -> Option<String> {
    enabled.then(|| {
        format!(
            "refs/factory/runs/{}/{}.{}",
            claimed.run.id, claimed.task.id, claimed.lease_epoch
        )
    })
}

async fn prepare_omp_yolo_action(
    step_timeout: Duration,
    store: &dyn RunQueryStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    default_max_output_bytes: Option<u64>,
    action: &OmpYoloAction,
) -> Result<PreparedHarnessAction, RunStoreError> {
    let OmpYoloAction {
        prompt,
        model,
        llm_provider_ref,
        mcp_servers,
        skills,
        output_schema,
        workspace,
        network,
        max_output_bytes: step_max_output_bytes,
        inputs,
        outputs,
        require_approval_binding,
        publish_revision,
        include_workflow_snapshot,
    } = action;

    let remaining_budget = claimed
        .run
        .limits
        .max_cost_usd()
        .saturating_sub(claimed.run.cost_usd);
    if remaining_budget.is_zero() {
        return Err(RunStoreError::BudgetExceeded {
            reason: format!(
                "max_cost_usd exceeded ({} / {})",
                claimed.run.cost_usd,
                claimed.run.limits.max_cost_usd()
            ),
        });
    }
    let mut input_files = Vec::new();
    if *require_approval_binding {
        let plan_artifact = verify_approval_binding(store, artifacts, claimed).await?;
        input_files.push((plan_artifact.logical_path, plan_artifact.body));
    }
    if *include_workflow_snapshot {
        // Host-generated from the run's bound snapshot; fails closed when
        // the snapshot no longer hashes to `workflow_sha256`, so a reviewer
        // can never be shown a different revision than the one approved.
        let ctx = super::build_workflow_review_context(&claimed.run)?;
        for (path, body) in [
            (
                super::review_context::WORKFLOW_SNAPSHOT_PATH,
                claimed.run.workflow_yaml.as_bytes(),
            ),
            (
                super::review_context::WORKFLOW_REVIEW_PATH,
                super::render_workflow_review_context(&ctx).as_bytes(),
            ),
        ] {
            let rel = RelativeArtifactPath::parse(path)?;
            if !input_files.iter().any(|(existing, _)| existing == &rel) {
                input_files.push((rel, body.to_vec()));
            }
        }
    }
    load_extra_inputs(artifacts, claimed, inputs, &mut input_files).await?;

    Ok(PreparedHarnessAction {
        workspace_mode: map_workspace(*workspace),
        network_access: map_network(*network),
        command: HarnessCommand::OmpYolo {
            prompt: render_prompt_template(prompt, claimed),
            model: model.clone(),
            llm_provider_ref: llm_provider_ref.clone(),
            mcp_servers: mcp_servers.clone(),
            skills: skills.clone(),
            max_cost_usd: remaining_budget,
            max_time: step_timeout,
            output_schema: output_schema.clone(),
            max_output_bytes: resolve_max_output_bytes(
                *step_max_output_bytes,
                default_max_output_bytes,
                claimed.task.state_name.as_str(),
            )?,
        },
        input_files,
        expected_output_artifacts: parse_artifact_paths(outputs)?,
        publish_revision_ref: task_publish_ref(claimed, *publish_revision),
        change_request: None,
    })
}

async fn prepare_command_action(
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    default_max_output_bytes: Option<u64>,
    action: &CommandAction,
) -> Result<PreparedHarnessAction, RunStoreError> {
    let CommandAction {
        workspace,
        network,
        max_output_bytes: step_max_output_bytes,
        inputs,
        outputs,
        publish_revision,
        ..
    } = action;

    let mut input_files = Vec::new();
    load_extra_inputs(artifacts, claimed, inputs, &mut input_files).await?;
    let merged_env = super::review_context::resolve_command_env(action, &claimed.run);
    // The repository environment is snapshotted at run creation and the
    // step env is capped at MAX_ENV_VARS each, but the sandbox applies
    // the same cap to the merged map; refuse here, before the harness
    // launch, instead of failing opaquely inside it.
    if merged_env.len() > MAX_ENV_VARS {
        return Err(RunStoreError::Domain(DomainError::InvalidWorkflow {
            reason: format!(
                "state `{}`: merged environment has {} entries (maximum {MAX_ENV_VARS})",
                claimed.task.state_name,
                merged_env.len()
            ),
        }));
    }
    let resolved_argv = super::review_context::resolve_command_argv(action, &claimed.run)
        .ok_or_else(|| {
            RunStoreError::Domain(DomainError::InvalidWorkflow {
                reason: format!(
                    "state `{}`: command step has no argv and the run has no verify_command \
                     (no factory default command)",
                    claimed.task.state_name
                ),
            })
        })?;

    Ok(PreparedHarnessAction {
        workspace_mode: map_workspace(*workspace),
        network_access: map_network(*network),
        command: HarnessCommand::Command {
            argv: resolved_argv,
            env: merged_env,
            max_output_bytes: resolve_max_output_bytes(
                *step_max_output_bytes,
                default_max_output_bytes,
                claimed.task.state_name.as_str(),
            )?,
        },
        input_files,
        expected_output_artifacts: parse_artifact_paths(outputs)?,
        publish_revision_ref: task_publish_ref(claimed, *publish_revision),
        change_request: None,
    })
}

fn prepare_git_publish_action(
    claimed: &ClaimedTask,
    action: &GitPublishAction,
) -> Result<PreparedHarnessAction, RunStoreError> {
    let GitPublishAction {
        network,
        change_request_base,
        change_request_title,
        change_request_body,
        ..
    } = action;

    let change_request = match (
        change_request_base,
        change_request_title,
        change_request_body,
    ) {
        (Some(base), Some(title), Some(body)) => {
            // Titles are plain text on GitHub: render the plain variant so
            // `&` / `<` stay literal instead of showing as entities (#411).
            let rendered_title = crate::text::truncate_chars(
                &render_work_item_title_placeholders(title, claimed.run.origin.as_ref())
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>(),
                200,
            );
            let rendered_body = crate::text::truncate_bytes(
                &render_work_item_placeholders(body, claimed.run.origin.as_ref()),
                MAX_TEXT_LEN,
            )
            .to_owned();
            Some(
                crate::forge::ChangeRequestInput::new(
                    format!("factory/{}", claimed.run.id),
                    base.clone(),
                    rendered_title,
                    rendered_body,
                )
                .map_err(|e| {
                    RunStoreError::Domain(DomainError::InvalidWorkflow {
                        reason: e.to_string(),
                    })
                })?,
            )
        }
        (None, None, None) => None,
        _ => {
            return Err(RunStoreError::Domain(DomainError::InvalidWorkflow {
                reason: "git_publish change-request fields must be set together".to_owned(),
            }));
        }
    };

    Ok(PreparedHarnessAction {
        workspace_mode: WorkspaceMode::WritableWorktree,
        network_access: map_network(*network),
        command: HarnessCommand::GitPublish,
        input_files: Vec::new(),
        expected_output_artifacts: Vec::new(),
        publish_revision_ref: Some(format!("refs/heads/factory/{}", claimed.run.id)),
        change_request,
    })
}

async fn verify_approval_binding(
    store: &dyn RunQueryStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
) -> Result<Artifact, RunStoreError> {
    // The binding carried in task input is untrusted: it must match an
    // Approved approval recorded in the store for this run. When the input
    // carries no binding (a task reached via a path other than the
    // `on_approve` edge, e.g. a catch loop back to an approved task), fall
    // back to the store's latest approved binding instead of failing.
    let input_binding: Option<ApprovalBinding> = match claimed.task.input_json.get("binding") {
        Some(binding_val) => Some(serde_json::from_value(binding_val.clone()).map_err(|e| {
            RunStoreError::Decode {
                entity: "approval_binding",
                message: e.to_string(),
                source: Some(Box::new(e)),
            }
        })?),
        None => None,
    };

    let auth = AuthContext::system_for_tenant(claimed.tenant_id);
    let approval = store
        .get_latest_approval(&auth, claimed.run.id)
        .await?
        .ok_or_else(|| {
            RunStoreError::Domain(DomainError::ApprovalBindingMismatch {
                reason: format!("no approval request found for run `{}`", claimed.run.id),
            })
        })?;
    let binding = input_binding.unwrap_or_else(|| approval.binding.clone());
    if approval.run_id != claimed.run.id {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "approval belongs to a different run".to_owned(),
            },
        ));
    }
    if approval.status != ApprovalStatus::Approved {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: format!("approval `{}` is not approved", approval.id),
            },
        ));
    }
    if approval.binding != binding {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "approval binding does not match task input binding".to_owned(),
            },
        ));
    }
    if binding.base_commit_sha != claimed.run.base_commit_sha {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "base_commit_sha changed since approval".to_owned(),
            },
        ));
    }
    if binding.workflow_sha256 != claimed.run.workflow_sha256 {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "workflow_sha256 changed since approval".to_owned(),
            },
        ));
    }
    let plan_artifact = artifacts
        .get_artifact(&auth, binding.plan_artifact_id)
        .await?;
    if plan_artifact.run_id != claimed.run.id {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "plan artifact belongs to a different run".to_owned(),
            },
        ));
    }
    if plan_artifact.sha256 != binding.plan_sha256 {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "plan artifact sha256 does not match approval binding".to_owned(),
            },
        ));
    }
    Ok(plan_artifact)
}

async fn load_extra_inputs(
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    inputs: &[String],
    out: &mut Vec<(RelativeArtifactPath, Vec<u8>)>,
) -> Result<(), RunStoreError> {
    if inputs.is_empty() {
        return Ok(());
    }
    let auth = AuthContext::system_for_tenant(claimed.tenant_id);
    let summaries = artifacts
        .list_artifact_summaries(&auth, claimed.run.id)
        .await?;
    for path_str in inputs {
        let rel = RelativeArtifactPath::parse(path_str)?;
        if out.iter().any(|(existing, _)| existing == &rel) {
            continue;
        }
        let summary = summaries
            .iter()
            .rev()
            .find(|s| s.logical_path == rel)
            .ok_or_else(|| RunStoreError::InvalidTransition {
                reason: format!("required input artifact `{path_str}` not found for run"),
            })?;
        let full = artifacts.get_artifact(&auth, summary.id).await?;
        out.push((full.logical_path, full.body));
    }
    Ok(())
}

fn parse_artifact_paths(paths: &[String]) -> Result<Vec<RelativeArtifactPath>, RunStoreError> {
    paths
        .iter()
        .map(|p| RelativeArtifactPath::parse(p).map_err(RunStoreError::from))
        .collect()
}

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
fn render_work_item_placeholders(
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
fn render_work_item_title_placeholders(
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

fn render_prompt_template(template: &str, claimed: &ClaimedTask) -> String {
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

const fn map_workspace(mode: WorkspaceAccess) -> WorkspaceMode {
    match mode {
        WorkspaceAccess::ReadOnly => WorkspaceMode::ReadOnly,
        WorkspaceAccess::WritableWorktree => WorkspaceMode::WritableWorktree,
    }
}

const fn map_network(policy: NetworkPolicy) -> NetworkAccess {
    match policy {
        NetworkPolicy::Disabled => NetworkAccess::Disabled,
        NetworkPolicy::Enabled => NetworkAccess::Enabled,
    }
}

#[cfg(test)]
mod tests;
