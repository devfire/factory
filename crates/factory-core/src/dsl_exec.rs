use crate::error::{DomainError, StoreError};
use crate::identity::AuthContext;
use crate::ids::{ArtifactId, ExternalExecutionId, RelativeArtifactPath, Sha256Hex, StateName};
use crate::model::{
    ApprovalBinding, ApprovalStatus, Artifact, ClaimedTask, HarnessCommand, HarnessRequest,
    IdempotencyPolicy, NetworkAccess, RetryPolicy, RunStatus, WorkspaceMode,
};
use crate::ports::{ArtifactStore, NewArtifact, NextRunAction, RunStore};
use factory_dsl::{
    NetworkPolicy, RetryRule, StateDef, TaskAction, TaskState, WorkflowDef, WorkspaceAccess,
};
use std::time::Duration;

/// Parses and validates a workflow YAML string, returning its AST and canonical SHA-256 digest.
///
/// # Errors
///
/// Returns `StoreError::Domain(DomainError::InvalidWorkflow)` when `yaml` fails DSL
/// parsing/validation or canonical hashing, and propagates `DomainError` from
/// `Sha256Hex::parse` if the canonical digest is not valid lowercase hex.
pub fn parse_workflow(yaml: &str) -> Result<(WorkflowDef, Sha256Hex), StoreError> {
    let def = factory_dsl::parse_and_validate(yaml).map_err(|err| {
        StoreError::Domain(DomainError::InvalidWorkflow {
            reason: err.to_string(),
        })
    })?;
    let hex = factory_dsl::canonical_sha256(&def).map_err(|err| {
        StoreError::Domain(DomainError::InvalidWorkflow {
            reason: err.to_string(),
        })
    })?;
    let sha = Sha256Hex::parse(&hex)?;
    Ok((def, sha))
}

/// Returns the initial state name and idempotency policy for a validated workflow.
///
/// # Errors
///
/// Returns `StoreError::Domain(DomainError::InvalidWorkflow)` when `workflow.start_at`
/// is absent from `workflow.states`, and propagates `DomainError` from
/// `StateName::parse` if the start state name is not a valid identifier.
pub fn initial_state_for(
    workflow: &WorkflowDef,
) -> Result<(StateName, IdempotencyPolicy), StoreError> {
    let start_state = workflow.states.get(&workflow.start_at).ok_or_else(|| {
        StoreError::Domain(DomainError::InvalidWorkflow {
            reason: format!("start_at `{}` missing from states", workflow.start_at),
        })
    })?;
    let name = StateName::parse(&workflow.start_at)?;
    let policy = IdempotencyPolicy::from_dsl(start_state.effective_idempotency());
    Ok((name, policy))
}

/// Resolves the next state name and idempotency policy when an approval gate is decided.
///
/// # Errors
///
/// Returns `StoreError::InvalidTransition` when `gate_state_name` is not a
/// `wait_for_approval` state, `StoreError::Domain(DomainError::InvalidWorkflow)`
/// when the approve/reject target is missing from the workflow, and propagates
/// `DomainError` from `StateName::parse` for an invalid target name.
pub fn approval_decision_target(
    workflow: &WorkflowDef,
    gate_state_name: &str,
    approved: bool,
) -> Result<(StateName, IdempotencyPolicy), StoreError> {
    let Some(StateDef::WaitForApproval(wait)) = workflow.states.get(gate_state_name) else {
        return Err(StoreError::InvalidTransition {
            reason: format!(
                "state `{gate_state_name}` is not a wait_for_approval state in workflow `{}`",
                workflow.name
            ),
        });
    };
    let target_name = if approved {
        wait.on_approve.as_str()
    } else {
        wait.on_reject.as_str()
    };
    let target_state = workflow.states.get(target_name).ok_or_else(|| {
        StoreError::Domain(DomainError::InvalidWorkflow {
            reason: format!("approval target state `{target_name}` missing from workflow"),
        })
    })?;
    Ok((
        StateName::parse(target_name)?,
        IdempotencyPolicy::from_dsl(target_state.effective_idempotency()),
    ))
}

/// Builds a [`HarnessRequest`] for a DSL [`TaskState`].
///
/// # Errors
///
/// Returns `StoreError::BudgetExceeded` when the run's remaining cost budget is
/// zero, `StoreError` when loading/verifying a referenced input or approval-plan
/// artifact fails, and propagates `DomainError` when an expected output artifact
/// path fails `RelativeArtifactPath` validation.
// Cohesive request construction: branching over task-action variants and inputs; splitting would scatter one assembly sequence.
#[allow(clippy::too_many_lines)]
pub async fn build_task_harness_request(
    step_timeout: Duration,
    store: &dyn RunStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    task_state: &TaskState,
    external_id: &ExternalExecutionId,
) -> Result<HarnessRequest, StoreError> {
    let input_commit_or_ref = claimed.input_revision.as_ref().map_or_else(
        || claimed.run.base_commit_sha.clone(),
        |r| r.revision_ref.clone(),
    );

    match &task_state.action {
        TaskAction::OmpYolo {
            prompt,
            model,
            llm_provider_ref,
            output_schema,
            workspace,
            network,
            inputs,
            outputs,
            require_approval_binding,
            publish_revision,
        } => {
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

            let rendered_prompt = render_prompt_template(prompt, claimed);
            let expected_output_artifacts = parse_artifact_paths(outputs)?;
            let publish_revision_ref = if *publish_revision {
                Some(format!(
                    "refs/factory/runs/{}/{}",
                    claimed.run.id, claimed.task.id
                ))
            } else {
                None
            };

            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: map_workspace(*workspace),
                network_access: map_network(*network),
                command: HarnessCommand::OmpYolo {
                    prompt: rendered_prompt,
                    model: model.clone(),
                    llm_provider_ref: llm_provider_ref.clone(),
                    max_cost_usd: remaining_budget,
                    max_time: step_timeout,
                    output_schema: output_schema.clone(),
                },
                input_files,
                expected_output_artifacts,
                publish_revision_ref,
                change_request: None,
                llm_credentials: Vec::new(),
            })
        }
        TaskAction::Command {
            argv,
            workspace,
            network,
            inputs,
            outputs,
            publish_revision,
        } => {
            let mut input_files = Vec::new();
            load_extra_inputs(artifacts, claimed, inputs, &mut input_files).await?;
            let resolved_argv = if !argv.is_empty() {
                argv.clone()
            } else if !claimed.run.verify_command.is_empty() {
                claimed.run.verify_command.clone()
            } else {
                vec![
                    "cargo".to_owned(),
                    "test".to_owned(),
                    "--all-targets".to_owned(),
                ]
            };
            let expected_output_artifacts = parse_artifact_paths(outputs)?;
            let publish_revision_ref = if *publish_revision {
                Some(format!(
                    "refs/factory/runs/{}/{}",
                    claimed.run.id, claimed.task.id
                ))
            } else {
                None
            };
            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: map_workspace(*workspace),
                network_access: map_network(*network),
                command: HarnessCommand::Command {
                    argv: resolved_argv,
                },
                input_files,
                expected_output_artifacts,
                publish_revision_ref,
                change_request: None,
                llm_credentials: Vec::new(),
            })
        }
        TaskAction::GitPublish {
            network,
            change_request_base,
            change_request_title,
            change_request_body,
            ..
        } => {
            let publish_branch = format!("refs/heads/factory/{}", claimed.run.id);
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
                        StoreError::Domain(crate::error::DomainError::InvalidWorkflow {
                            reason: e.to_string(),
                        })
                    })?,
                ),
                (None, None, None) => None,
                _ => {
                    return Err(StoreError::Domain(
                        crate::error::DomainError::InvalidWorkflow {
                            reason: "git_publish change-request fields must be set together"
                                .to_owned(),
                        },
                    ));
                }
            };
            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: WorkspaceMode::WritableWorktree,
                network_access: map_network(*network),
                command: HarnessCommand::Command {
                    argv: vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
                },
                input_files: Vec::new(),
                expected_output_artifacts: Vec::new(),
                publish_revision_ref: Some(publish_branch),
                change_request,
                llm_credentials: Vec::new(),
            })
        }
    }
}

/// Transition target parameters passed into [`resolve_next_action`].
pub struct NextTransitionInput<'a> {
    pub next_target: Option<&'a str>,
    pub end: bool,
    pub output_json: serde_json::Value,
    pub use_output_revision: bool,
    pub pending_artifacts: &'a [NewArtifact],
}

/// Resolves the [`NextRunAction`] for a state transition (`next` target or `end: true`).
///
/// # Errors
///
/// Returns `StoreError::InvalidTransition` when neither `next` nor `end` is set or
/// the next state is unknown, propagates artifact-store errors while resolving a
/// `wait_for_approval` plan artifact, and propagates `DomainError` from
/// `StateName::parse` for an invalid target name.
pub async fn resolve_next_action(
    workflow: &WorkflowDef,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    input: NextTransitionInput<'_>,
) -> Result<NextRunAction, StoreError> {
    if input.end {
        return Ok(NextRunAction::FinishRun {
            status: RunStatus::Succeeded,
        });
    }
    let Some(target_name) = input.next_target else {
        return Err(StoreError::InvalidTransition {
            reason: format!(
                "state `{}` has neither `next` nor `end`",
                claimed.task.state_name
            ),
        });
    };
    let target_state =
        workflow
            .states
            .get(target_name)
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("unknown next state `{target_name}`"),
            })?;

    match target_state {
        StateDef::WaitForApproval(wait) => {
            let (plan_artifact_id, plan_sha256) = find_artifact_ref_by_path(
                artifacts,
                claimed.tenant_id,
                claimed.run.id,
                &wait.plan_artifact,
                input.pending_artifacts,
            )
            .await?;
            let binding = ApprovalBinding {
                plan_artifact_id,
                plan_sha256,
                base_commit_sha: claimed.run.base_commit_sha.clone(),
                workflow_sha256: claimed.run.workflow_sha256.clone(),
            };
            Ok(NextRunAction::WaitForApproval {
                state_name: StateName::parse(target_name)?,
                binding,
                prompt: wait.prompt.clone(),
                timeout: Duration::from_secs(wait.timeout_secs),
            })
        }
        StateDef::Task(_)
        | StateDef::Choice(_)
        | StateDef::Pass(_)
        | StateDef::Succeed(_)
        | StateDef::Fail(_) => Ok(NextRunAction::ScheduleTask {
            state_name: StateName::parse(target_name)?,
            idempotency_policy: IdempotencyPolicy::from_dsl(target_state.effective_idempotency()),
            input_json: input.output_json,
            use_output_revision: input.use_output_revision,
        }),
    }
}

/// Finds the first matching [`RetryRule`] for `error_code` and converts it into a [`RetryPolicy`].
#[must_use]
pub fn matching_retry_policy(rules: &[RetryRule], error_code: &str) -> Option<RetryPolicy> {
    let rule = rules.iter().find(|r| {
        r.error_equals
            .iter()
            .any(|pattern| pattern == "States.ALL" || pattern == error_code)
    })?;
    Some(RetryPolicy {
        max_attempts: rule.max_attempts,
        initial_interval: Duration::from_secs(rule.initial_interval_secs),
        max_interval: Duration::from_secs(rule.max_interval_secs),
        backoff_multiplier: rule.backoff_rate,
    })
}

/// Finds the first matching `Catch` target state for `error_code`.
#[must_use]
pub fn matching_catch_target<'a>(task_state: &'a TaskState, error_code: &str) -> Option<&'a str> {
    task_state
        .catch
        .iter()
        .find(|rule| {
            rule.error_equals
                .iter()
                .any(|pattern| pattern == "States.ALL" || pattern == error_code)
        })
        .map(|rule| rule.next.as_str())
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

async fn find_artifact_ref_by_path(
    artifacts: &dyn ArtifactStore,
    tenant_id: uuid::Uuid,
    run_id: crate::ids::RunId,
    path_str: &str,
    pending_artifacts: &[NewArtifact],
) -> Result<(ArtifactId, Sha256Hex), StoreError> {
    let rel = RelativeArtifactPath::parse(path_str)?;
    if let Some(found) = pending_artifacts
        .iter()
        .rev()
        .find(|a| a.logical_path() == &rel)
    {
        return Ok((found.id(), found.sha256().clone()));
    }
    let auth = AuthContext::system_for_tenant(tenant_id);
    let summaries = artifacts.list_artifact_summaries(&auth, run_id).await?;
    let summary = summaries
        .iter()
        .rev()
        .find(|s| s.logical_path == rel)
        .ok_or_else(|| StoreError::InvalidTransition {
            reason: format!("wait_for_approval artifact `{path_str}` was not produced"),
        })?;
    Ok((summary.id, summary.sha256.clone()))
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
    use crate::ids::{
        ApprovalId, ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch,
        RelativeArtifactPath, RevisionId, RunId, TaskId, WorkerId,
    };
    use crate::model::{
        ApprovalDecision, ApprovalRequest, ArtifactSummary, AttemptErrorKind, AttemptStatus,
        CostUsd, CreateRunRequest, IdempotencyPolicy, IdempotentOutcome, RunEvent, RunLimits,
        TaskAttempt, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
    };
    use crate::ports::{
        CompleteTaskTransition, FailTaskTransition, ScheduleRetryTransition, SweepReport,
    };
    use async_trait::async_trait;
    use chrono::{DateTime, Utc};

    struct FakeStore {
        latest_approval: Option<ApprovalRequest>,
    }

    #[async_trait]
    impl RunStore for FakeStore {
        async fn get_latest_approval(
            &self,
            _: &crate::identity::AuthContext,
            _run_id: RunId,
        ) -> Result<Option<ApprovalRequest>, StoreError> {
            Ok(self.latest_approval.clone())
        }
        async fn create_run_idempotent(
            &self,
            _: &crate::identity::AuthContext,
            _: &IdempotencyKey,
            _: &CreateRunRequest,
            _: DateTime<Utc>,
        ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
            unimplemented!()
        }
        async fn claim_next_task(
            &self,
            _: &WorkerId,
            _: Duration,
            _: DateTime<Utc>,
        ) -> Result<Option<ClaimedTask>, StoreError> {
            unimplemented!()
        }
        async fn renew_lease(
            &self,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: Duration,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn record_attempt_started(
            &self,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: &ExternalExecutionId,
            _: DateTime<Utc>,
        ) -> Result<TaskAttempt, StoreError> {
            unimplemented!()
        }
        async fn record_attempt_finished(
            &self,
            _: AttemptId,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: AttemptStatus,
            _: Option<i32>,
            _: Option<CostUsd>,
            _: Option<AttemptErrorKind>,
            _: Option<uuid::Uuid>,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn complete_task_fenced(
            &self,
            _: CompleteTaskTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn fail_task_fenced(
            &self,
            _: FailTaskTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn schedule_retry_fenced(
            &self,
            _: ScheduleRetryTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn sweep_maintenance(
            &self,
            _: DateTime<Utc>,
            _: u32,
        ) -> Result<SweepReport, StoreError> {
            unimplemented!()
        }
        async fn decide_approval_idempotent(
            &self,
            _: &crate::identity::AuthContext,
            _: &IdempotencyKey,
            _: RunId,
            _: &ApprovalDecision,
            _: DateTime<Utc>,
        ) -> Result<ApprovalRequest, StoreError> {
            unimplemented!()
        }
        async fn get_run(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<WorkflowRun, StoreError> {
            unimplemented!()
        }
        async fn list_runs(
            &self,
            _: &crate::identity::AuthContext,
            _: u32,
        ) -> Result<Vec<WorkflowRun>, StoreError> {
            unimplemented!()
        }
        async fn list_tasks(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Vec<WorkflowTask>, StoreError> {
            unimplemented!()
        }
        async fn list_events(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
            _: i64,
            _: u32,
        ) -> Result<Vec<RunEvent>, StoreError> {
            unimplemented!()
        }
        async fn get_revision(
            &self,
            _: &crate::identity::AuthContext,
            _: RevisionId,
        ) -> Result<WorkspaceRevision, StoreError> {
            unimplemented!()
        }
    }

    struct FakeArtifacts {
        artifact: Artifact,
    }

    #[async_trait]
    impl ArtifactStore for FakeArtifacts {
        async fn get_artifact(
            &self,
            _: &crate::identity::AuthContext,
            _: ArtifactId,
        ) -> Result<Artifact, StoreError> {
            Ok(self.artifact.clone())
        }
        async fn put_artifact(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
            _: TaskId,
            _: RelativeArtifactPath,
            _: &str,
            _: Vec<u8>,
            _: DateTime<Utc>,
        ) -> Result<Artifact, StoreError> {
            unimplemented!()
        }
        async fn list_artifacts(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Vec<Artifact>, StoreError> {
            unimplemented!()
        }
        async fn list_artifact_summaries(
            &self,
            _: &crate::identity::AuthContext,
            _: RunId,
        ) -> Result<Vec<ArtifactSummary>, StoreError> {
            unimplemented!()
        }
    }

    fn fixture() -> (ClaimedTask, ApprovalBinding, Artifact) {
        let now = Utc::now();
        let run_id = RunId::new();
        let workflow_sha256 = Sha256Hex::digest_bytes(b"yaml");
        let plan_sha256 = Sha256Hex::digest_bytes(b"plan");
        let binding = ApprovalBinding {
            plan_artifact_id: ArtifactId::new(),
            plan_sha256: plan_sha256.clone(),
            base_commit_sha: "deadbeef".to_owned(),
            workflow_sha256: workflow_sha256.clone(),
        };
        let run = WorkflowRun {
            id: run_id,
            tenant_id: uuid::Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "test".to_owned(),
            workflow_yaml: "yaml".to_owned(),
            workflow_sha256,
            repo_url: "https://example.invalid/repo.git".to_owned(),
            base_commit_sha: "deadbeef".to_owned(),
            prompt: "noop".to_owned(),
            verify_command: Vec::new(),
            status: RunStatus::Running,
            limits: RunLimits::default(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let task = WorkflowTask {
            id: TaskId::new(),
            run_id,
            state_name: StateName::parse("Implement").unwrap(),
            visit_index: 1,
            status: TaskStatus::Running,
            idempotency_policy: IdempotencyPolicy::SafeToRepeat,
            input_revision_id: None,
            output_revision_id: None,
            input_json: serde_json::json!({ "binding": binding }),
            output_json: None,
            lease_owner: None,
            lease_epoch: LeaseEpoch::from_i64(1),
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        let artifact = Artifact {
            id: binding.plan_artifact_id,
            run_id,
            task_id: task.id,
            logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
            content_type: "text/markdown".to_owned(),
            sha256: plan_sha256,
            body: b"plan".to_vec(),
            created_at: now,
        };
        (
            ClaimedTask {
                tenant_id: uuid::Uuid::nil(),
                run,
                task,
                input_revision: None,
                lease_owner: WorkerId::parse("worker-1.prod").unwrap(),
                lease_epoch: LeaseEpoch::from_i64(1),
            },
            binding,
            artifact,
        )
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
