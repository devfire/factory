use crate::error::{DomainError, StoreError};
use crate::identity::AuthContext;
use crate::ids::{ExternalExecutionId, RelativeArtifactPath};
use crate::model::{
    ApprovalBinding, ApprovalStatus, Artifact, ClaimedTask, HarnessCommand, HarnessRequest,
    NetworkAccess, OutputByteLimit, WorkspaceMode,
};
use crate::ports::{ArtifactStore, RunStore};
use factory_dsl::{
    FACTORY_MAX_OUTPUT_BYTES, NetworkPolicy, TaskAction, TaskState, WorkspaceAccess,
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
) -> Result<OutputByteLimit, StoreError> {
    let invalid = |reason: String| StoreError::Domain(DomainError::InvalidWorkflow { reason });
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
/// Returns `StoreError::BudgetExceeded` when the run's remaining cost budget is
/// zero, `StoreError` when loading/verifying a referenced input or approval-plan
/// artifact fails, `StoreError::Domain(DomainError::InvalidWorkflow)` when the
/// step has no `max_output_bytes` and the workflow sets no
/// `default_max_output_bytes` (or the effective value exceeds the factory
/// maximum), and propagates `DomainError` when an expected output artifact
/// path fails `RelativeArtifactPath` validation.
pub async fn build_task_harness_request(
    step_timeout: Duration,
    store: &dyn RunStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    default_max_output_bytes: Option<u64>,
    task_state: &TaskState,
    external_id: &ExternalExecutionId,
) -> Result<HarnessRequest, StoreError> {
    let input_commit_or_ref = claimed.input_revision.as_ref().map_or_else(
        || claimed.run.base_commit_sha.clone(),
        |r| r.revision_ref.clone(),
    );

    let prepared = match &task_state.action {
        TaskAction::OmpYolo { .. } => {
            prepare_omp_yolo_action(
                step_timeout,
                store,
                artifacts,
                claimed,
                default_max_output_bytes,
                &task_state.action,
            )
            .await?
        }
        TaskAction::Command { .. } => {
            prepare_command_action(
                artifacts,
                claimed,
                default_max_output_bytes,
                &task_state.action,
            )
            .await?
        }
        TaskAction::GitPublish { .. } => prepare_git_publish_action(claimed, &task_state.action)?,
    };

    Ok(HarnessRequest {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        external_id: external_id.clone(),
        repo_url: claimed.run.repo_url.clone(),
        input_commit_or_ref,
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

fn task_publish_ref(claimed: &ClaimedTask, enabled: bool) -> Option<String> {
    enabled.then(|| format!("refs/factory/runs/{}/{}", claimed.run.id, claimed.task.id))
}

async fn prepare_omp_yolo_action(
    step_timeout: Duration,
    store: &dyn RunStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    default_max_output_bytes: Option<u64>,
    action: &TaskAction,
) -> Result<PreparedHarnessAction, StoreError> {
    let TaskAction::OmpYolo {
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
    } = action
    else {
        unreachable!("prepare_omp_yolo_action called with non-OmpYolo action");
    };

    let remaining_budget = claimed
        .run
        .limits
        .max_cost_usd()
        .saturating_sub(claimed.run.cost_usd);
    if remaining_budget.is_zero() {
        return Err(StoreError::BudgetExceeded {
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
    action: &TaskAction,
) -> Result<PreparedHarnessAction, StoreError> {
    let TaskAction::Command {
        argv,
        env,
        workspace,
        network,
        max_output_bytes: step_max_output_bytes,
        inputs,
        outputs,
        publish_revision,
    } = action
    else {
        unreachable!("prepare_command_action called with non-Command action");
    };

    let mut input_files = Vec::new();
    load_extra_inputs(artifacts, claimed, inputs, &mut input_files).await?;
    let resolved_argv = if !argv.is_empty() {
        argv.clone()
    } else if !claimed.run.verify_command.is_empty() {
        claimed.run.verify_command.clone()
    } else {
        vec!["cargo".into(), "test".into(), "--all-targets".into()]
    };

    Ok(PreparedHarnessAction {
        workspace_mode: map_workspace(*workspace),
        network_access: map_network(*network),
        command: HarnessCommand::Command {
            argv: resolved_argv,
            env: env.clone(),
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
    action: &TaskAction,
) -> Result<PreparedHarnessAction, StoreError> {
    let TaskAction::GitPublish {
        network,
        change_request_base,
        change_request_title,
        change_request_body,
        ..
    } = action
    else {
        unreachable!("prepare_git_publish_action called with non-GitPublish action");
    };

    let change_request = match (
        change_request_base,
        change_request_title,
        change_request_body,
    ) {
        (Some(base), Some(title), Some(body)) => Some(
            crate::forge::ChangeRequestInput::new(
                format!("factory/{}", claimed.run.id),
                base.clone(),
                title.clone(),
                body.clone(),
            )
            .map_err(|e| {
                StoreError::Domain(DomainError::InvalidWorkflow {
                    reason: e.to_string(),
                })
            })?,
        ),
        (None, None, None) => None,
        _ => {
            return Err(StoreError::Domain(DomainError::InvalidWorkflow {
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
    store: &dyn RunStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
) -> Result<Artifact, StoreError> {
    let binding_val = claimed
        .task
        .input_json
        .get("binding")
        .cloned()
        .ok_or_else(|| {
            StoreError::Domain(DomainError::ApprovalBindingMismatch {
                reason: format!(
                    "missing approval binding on task `{}`",
                    claimed.task.state_name
                ),
            })
        })?;
    let binding: ApprovalBinding =
        serde_json::from_value(binding_val).map_err(|e| StoreError::Backend {
            message: format!("invalid approval binding json: {e}"),
            source: Some(Box::new(e)),
        })?;

    // The binding carried in task input is untrusted: it must match an
    // Approved approval recorded in the store for this run.
    let auth = AuthContext::system_for_tenant(claimed.tenant_id);
    let approval = store
        .get_latest_approval(&auth, claimed.run.id)
        .await?
        .ok_or_else(|| {
            StoreError::Domain(DomainError::ApprovalBindingMismatch {
                reason: format!("no approval request found for run `{}`", claimed.run.id),
            })
        })?;
    if approval.run_id != claimed.run.id {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: "approval belongs to a different run".to_owned(),
        }));
    }
    if approval.status != ApprovalStatus::Approved {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: format!("approval `{}` is not approved", approval.id),
        }));
    }
    if approval.binding != binding {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: "approval binding does not match task input binding".to_owned(),
        }));
    }
    if binding.base_commit_sha != claimed.run.base_commit_sha {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: "base_commit_sha changed since approval".to_owned(),
        }));
    }
    if binding.workflow_sha256 != claimed.run.workflow_sha256 {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: "workflow_sha256 changed since approval".to_owned(),
        }));
    }
    let plan_artifact = artifacts
        .get_artifact(&auth, binding.plan_artifact_id)
        .await?;
    if plan_artifact.run_id != claimed.run.id {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: "plan artifact belongs to a different run".to_owned(),
        }));
    }
    if plan_artifact.sha256 != binding.plan_sha256 {
        return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
            reason: "plan artifact sha256 does not match approval binding".to_owned(),
        }));
    }
    Ok(plan_artifact)
}

async fn load_extra_inputs(
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    inputs: &[String],
    out: &mut Vec<(RelativeArtifactPath, Vec<u8>)>,
) -> Result<(), StoreError> {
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
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("required input artifact `{path_str}` not found for run"),
            })?;
        let full = artifacts.get_artifact(&auth, summary.id).await?;
        out.push((full.logical_path, full.body));
    }
    Ok(())
}

fn parse_artifact_paths(paths: &[String]) -> Result<Vec<RelativeArtifactPath>, StoreError> {
    paths
        .iter()
        .map(|p| RelativeArtifactPath::parse(p).map_err(StoreError::from))
        .collect()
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
    // Single pass over the template: substituted values are never
    // re-scanned, so a literal placeholder inside run.prompt or feedback
    // cannot be expanded a second time.
    let placeholders: [(&str, &str); 3] = [
        ("{{run.prompt}}", &claimed.run.prompt),
        ("{{input.approval_feedback_section}}", &feedback_section),
        ("{{input.approval_feedback}}", feedback_raw),
    ];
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
mod tests {
    use super::*;
    use crate::ids::{ApprovalId, ArtifactId, RelativeArtifactPath, RunId, Sha256Hex, StateName};
    use crate::model::ApprovalRequest;
    use crate::test_support::{StubArtifactStore, StubRunStore, test_claimed_task};
    use async_trait::async_trait;
    use chrono::Utc;

    struct FakeStore {
        latest_approval: Option<ApprovalRequest>,
    }

    #[async_trait]
    impl StubRunStore for FakeStore {
        async fn get_latest_approval(
            &self,
            _: &crate::identity::AuthContext,
            _run_id: RunId,
        ) -> Result<Option<ApprovalRequest>, StoreError> {
            Ok(self.latest_approval.clone())
        }
    }

    struct FakeArtifacts {
        artifact: Artifact,
    }

    #[async_trait]
    impl StubArtifactStore for FakeArtifacts {
        async fn get_artifact(
            &self,
            _: &crate::identity::AuthContext,
            _: ArtifactId,
        ) -> Result<Artifact, StoreError> {
            Ok(self.artifact.clone())
        }
    }

    fn fixture() -> (ClaimedTask, ApprovalBinding, Artifact) {
        let now = Utc::now();
        let mut claimed = test_claimed_task(now);
        claimed.run.workflow_yaml = "yaml".to_owned();
        claimed.run.workflow_sha256 = Sha256Hex::digest_bytes(b"yaml");
        claimed.task.state_name = StateName::parse("Implement").unwrap();
        let plan_sha256 = Sha256Hex::digest_bytes(b"plan");
        let binding = ApprovalBinding {
            plan_artifact_id: ArtifactId::new(),
            plan_sha256: plan_sha256.clone(),
            base_commit_sha: claimed.run.base_commit_sha.clone(),
            workflow_sha256: claimed.run.workflow_sha256.clone(),
        };
        claimed.task.input_json = serde_json::json!({ "binding": binding });
        let artifact = Artifact {
            id: binding.plan_artifact_id,
            run_id: claimed.run.id,
            task_id: claimed.task.id,
            logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
            content_type: "text/markdown".to_owned(),
            sha256: plan_sha256,
            body: b"plan".to_vec(),
            created_at: now,
        };
        (claimed, binding, artifact)
    }

    fn approved_request(claimed: &ClaimedTask, binding: &ApprovalBinding) -> ApprovalRequest {
        let now = Utc::now();
        ApprovalRequest {
            id: ApprovalId::new(),
            run_id: claimed.run.id,
            task_id: claimed.task.id,
            binding: binding.clone(),
            prompt: "approve?".to_owned(),
            status: ApprovalStatus::Approved,
            reviewer: Some("reviewer".to_owned()),
            feedback: None,
            created_at: now,
            expires_at: now + chrono::Duration::hours(1),
            resolved_at: Some(now),
        }
    }

    #[tokio::test]
    async fn missing_approval_in_store_is_rejected() {
        let (claimed, _, artifact) = fixture();
        let store = FakeStore {
            latest_approval: None,
        };
        let artifacts = FakeArtifacts { artifact };
        let err = verify_approval_binding(&store, &artifacts, &claimed)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::Domain(DomainError::ApprovalBindingMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn approved_matching_approval_is_accepted() {
        let (claimed, binding, artifact) = fixture();
        let store = FakeStore {
            latest_approval: Some(approved_request(&claimed, &binding)),
        };
        let artifacts = FakeArtifacts { artifact };
        let verified = verify_approval_binding(&store, &artifacts, &claimed)
            .await
            .unwrap();
        assert_eq!(verified.id, binding.plan_artifact_id);
    }

    #[test]
    fn prompt_template_does_not_reexpand_substituted_values() {
        let (mut claimed, _, _) = fixture();
        claimed.run.prompt = "{{input.approval_feedback}}".to_owned();
        claimed.task.input_json = serde_json::json!({ "approval_feedback": "FEEDBACK" });
        assert_eq!(
            render_prompt_template("{{run.prompt}}", &claimed),
            "{{input.approval_feedback}}"
        );
    }

    #[test]
    fn step_limit_overrides_workflow_default() {
        let resolved = resolve_max_output_bytes(Some(2048), Some(4096), "Review").unwrap();
        assert_eq!(resolved.get(), 2048);
        let fallback = resolve_max_output_bytes(None, Some(4096), "Review").unwrap();
        assert_eq!(fallback.get(), 4096);
    }

    #[tokio::test]
    async fn git_publish_dispatches_without_workflow_default_output_limit() {
        let (claimed, _, artifact) = fixture();
        let store = FakeStore {
            latest_approval: None,
        };
        let artifacts = FakeArtifacts { artifact };
        let task_state = TaskState {
            action: TaskAction::GitPublish {
                workspace: WorkspaceAccess::WritableWorktree,
                network: NetworkPolicy::Enabled,
                change_request_base: None,
                change_request_title: None,
                change_request_body: None,
            },
            idempotency: None,
            retry: Vec::new(),
            catch: Vec::new(),
            next: None,
            end: true,
        };
        let req = build_task_harness_request(
            Duration::from_secs(60),
            &store,
            &artifacts,
            &claimed,
            None,
            &task_state,
            &ExternalExecutionId::fresh(),
        )
        .await
        .unwrap();
        assert!(matches!(req.command, HarnessCommand::GitPublish));
    }

    #[test]
    fn missing_step_and_workflow_limit_aborts() {
        let err = resolve_max_output_bytes(None, None, "Review").unwrap_err();
        assert!(matches!(
            err,
            StoreError::Domain(DomainError::InvalidWorkflow { .. })
        ));
        assert!(err.to_string().contains("default_max_output_bytes"));
    }

    #[test]
    fn limit_outside_factory_maximum_aborts() {
        for value in [0, FACTORY_MAX_OUTPUT_BYTES + 1] {
            let err = resolve_max_output_bytes(Some(value), Some(4096), "Review").unwrap_err();
            assert!(matches!(
                err,
                StoreError::Domain(DomainError::InvalidWorkflow { .. })
            ));
        }
        // The factory maximum itself is accepted.
        assert_eq!(
            resolve_max_output_bytes(Some(FACTORY_MAX_OUTPUT_BYTES), None, "Review")
                .unwrap()
                .get(),
            usize::try_from(FACTORY_MAX_OUTPUT_BYTES).unwrap()
        );
    }

    #[tokio::test]
    async fn plan_artifact_from_another_run_is_rejected() {
        let (claimed, binding, mut artifact) = fixture();
        artifact.run_id = RunId::new();
        let store = FakeStore {
            latest_approval: Some(approved_request(&claimed, &binding)),
        };
        let artifacts = FakeArtifacts { artifact };
        let err = verify_approval_binding(&store, &artifacts, &claimed)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::Domain(DomainError::ApprovalBindingMismatch { .. })
        ));
    }
}
