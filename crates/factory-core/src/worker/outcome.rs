use super::WorkerDeps;
use crate::dsl_exec;
use crate::error::StoreError;
use crate::model::{ClaimedTask, CostUsd, TaskOutcome, TaskStatus};
use crate::ports::{
    CompleteTaskTransition, FailTaskTransition, NewArtifact, NewWorkspaceRevision, NextRunAction,
    RunStore,
};
use chrono::{DateTime, Utc};
use factory_dsl::{TaskState, WorkflowDef};

/// Shared context for recording the outcome or failure of a DSL task state.
pub(super) struct OutcomeContext<'a> {
    pub(super) workflow: &'a WorkflowDef,
    pub(super) task_state: &'a TaskState,
    pub(super) active_delta: u64,
    pub(super) now: DateTime<Utc>,
}

/// Payload required to commit a fenced task completion transition.
pub(super) struct TaskCompletion {
    pub(super) output_json: serde_json::Value,
    pub(super) output_revision: Option<NewWorkspaceRevision>,
    pub(super) artifacts: Vec<NewArtifact>,
    pub(super) cost_delta_usd: CostUsd,
    pub(super) active_seconds_delta: u64,
    pub(super) next: NextRunAction,
}

/// Parameters for routing a caught task error to a DSL `Catch` target state.
pub(super) struct CatchTransition<'a> {
    pub(super) target: &'a str,
    pub(super) error_code: &'a str,
    pub(super) message: String,
    pub(super) cost_delta_usd: CostUsd,
    pub(super) active_seconds_delta: u64,
}

/// Returns `true` for deterministic transition/domain failures that retrying
/// cannot fix (bad next state, invalid target name, oversize artifact, ...).
/// These must fail the claimed task via [`fail_claimed`] instead of
/// propagating `Err`, which left the task stuck `Running` until lease expiry
/// and re-executed it (even re-running an entire LLM task).
#[must_use]
pub(super) fn is_permanent_transition_error(err: &StoreError) -> bool {
    matches!(
        err,
        StoreError::InvalidTransition { .. } | StoreError::Domain(_)
    )
}

/// If `err` is permanent, fails the claimed task and returns the outcome;
/// otherwise propagates `err` untouched.
///
/// # Errors
///
/// Propagates `err` unchanged when it is not permanent, or the `StoreError`
/// returned by `fail_task_fenced` when it is.
#[allow(clippy::too_many_arguments)]
pub(super) async fn fail_claimed_on_permanent(
    store: &dyn RunStore,
    claimed: &ClaimedTask,
    cost_delta_usd: CostUsd,
    active_seconds_delta: u64,
    now: DateTime<Utc>,
    err: StoreError,
) -> Result<(), StoreError> {
    if !is_permanent_transition_error(&err) {
        return Err(err);
    }
    let error_code = if matches!(
        &err,
        StoreError::Domain(crate::error::DomainError::ArtifactTooLarge { .. })
    ) {
        "ArtifactTooLarge"
    } else {
        "InvalidTransition"
    };
    let message = err.to_string();
    fail_claimed(
        store,
        claimed,
        TaskStatus::Failed,
        error_code,
        message,
        cost_delta_usd,
        active_seconds_delta,
        now,
    )
    .await
}

/// Processes a completed harness outcome: handles non-zero exit codes, persists artifacts,
/// resolves the next DSL action, and commits the fenced completion transition.
pub(super) async fn handle_task_outcome(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: OutcomeContext<'_>,
    outcome: TaskOutcome,
) -> Result<(), StoreError> {
    let cost_delta = outcome.cost_usd.unwrap_or(CostUsd::ZERO);
    metrics::histogram!("factory_worker_task_active_seconds")
        .record(f64::from(u32::try_from(ctx.active_delta).unwrap_or(u32::MAX)));

    if outcome.exit_code != 0 {
        let error_code = match outcome.exit_code {
            3 => "CostBudgetExceeded",
            4 => "OutputSchemaViolation",
            _ => "NonZeroExitCode",
        };
        metrics::counter!("factory_worker_tasks_total", "outcome" => error_code).increment(1);
        let message = format!(
            "step `{}` exited with code {}: {}",
            claimed.task.state_name, outcome.exit_code, outcome.stderr
        );
        if let Some(catch_target) = dsl_exec::matching_catch_target(ctx.task_state, error_code) {
            return transition_to_catch(
                deps,
                claimed,
                ctx.workflow,
                CatchTransition {
                    target: catch_target,
                    error_code,
                    message,
                    cost_delta_usd: cost_delta,
                    active_seconds_delta: ctx.active_delta,
                },
                ctx.now,
            )
            .await;
        }
        return fail_claimed(
            deps.store.as_ref(),
            claimed,
            TaskStatus::Failed,
            error_code,
            message,
            cost_delta,
            ctx.active_delta,
            ctx.now,
        )
        .await;
    }

    metrics::counter!("factory_worker_tasks_total", "outcome" => "succeeded").increment(1);
    let pending_artifacts = {
        let mut staged = Vec::with_capacity(outcome.collected_artifacts.len());
        for (rel_path, body) in outcome.collected_artifacts {
            let content_type = infer_content_type(&rel_path.as_str());
            match NewArtifact::new(rel_path, content_type, body) {
                Ok(artifact) => staged.push(artifact),
                Err(err) => {
                    return fail_claimed_on_permanent(
                        deps.store.as_ref(),
                        claimed,
                        cost_delta,
                        ctx.active_delta,
                        ctx.now,
                        err.into(),
                    )
                    .await;
                }
            }
        }
        staged
    };

    let output_revision =
        outcome
            .output_revision_ref
            .clone()
            .map(|rev_ref| NewWorkspaceRevision {
                repo_url: claimed.run.repo_url.clone(),
                base_commit_sha: outcome
                    .output_commit_sha
                    .clone()
                    .unwrap_or_else(|| claimed.run.base_commit_sha.clone()),
                revision_ref: rev_ref,
                parent_revision_id: claimed.task.input_revision_id,
            });
    let use_output_revision = output_revision.is_some();

    let output_json = serde_json::json!({
        "exit_code": outcome.exit_code,
        "cost_usd": outcome.cost_usd,
        "structured_output": outcome.structured_output,
        "output_revision_ref": outcome.output_revision_ref,
        "output_commit_sha": outcome.output_commit_sha,
    });

    let next = match dsl_exec::resolve_next_action(
        ctx.workflow,
        deps.artifacts.as_ref(),
        claimed,
        dsl_exec::NextTransitionInput {
            next_target: ctx.task_state.next.as_deref(),
            end: ctx.task_state.end,
            output_json: output_json.clone(),
            use_output_revision,
            pending_artifacts: &pending_artifacts,
        },
    )
    .await
    {
        Ok(next) => next,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                claimed,
                cost_delta,
                ctx.active_delta,
                ctx.now,
                err,
            )
            .await;
        }
    };

    complete_claimed(
        deps.store.as_ref(),
        claimed,
        TaskCompletion {
            output_json,
            output_revision,
            artifacts: pending_artifacts,
            cost_delta_usd: cost_delta,
            active_seconds_delta: ctx.active_delta,
            next,
        },
        ctx.now,
    )
    .await
}

/// Completes the current task by routing its error payload to a DSL `Catch` target state.
pub(super) async fn transition_to_catch(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &WorkflowDef,
    catch: CatchTransition<'_>,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let payload = serde_json::json!({
        "error_code": catch.error_code,
        "message": catch.message,
        "caught_from": claimed.task.state_name.as_str(),
    });
    let next = match dsl_exec::resolve_next_action(
        workflow,
        deps.artifacts.as_ref(),
        claimed,
        dsl_exec::NextTransitionInput {
            next_target: Some(catch.target),
            end: false,
            output_json: payload.clone(),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    {
        Ok(next) => next,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                claimed,
                catch.cost_delta_usd,
                catch.active_seconds_delta,
                now,
                err,
            )
            .await;
        }
    };
    complete_claimed(
        deps.store.as_ref(),
        claimed,
        TaskCompletion {
            output_json: payload,
            output_revision: None,
            artifacts: Vec::new(),
            cost_delta_usd: catch.cost_delta_usd,
            active_seconds_delta: catch.active_seconds_delta,
            next,
        },
        now,
    )
    .await
}

pub(super) async fn complete_claimed(
    store: &dyn RunStore,
    claimed: &ClaimedTask,
    completion: TaskCompletion,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
                output_json: completion.output_json,
                output_revision: completion.output_revision,
                artifacts: completion.artifacts,
                cost_delta_usd: completion.cost_delta_usd,
                active_seconds_delta: completion.active_seconds_delta,
                next: completion.next,
            },
            now,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fail_claimed(
    store: &dyn RunStore,
    claimed: &ClaimedTask,
    task_status: TaskStatus,
    error_code: &str,
    message: String,
    cost_delta_usd: CostUsd,
    active_seconds_delta: u64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    store
        .fail_task_fenced(
            FailTaskTransition {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
                task_status,
                error_code: error_code.to_owned(),
                message,
                cost_delta_usd,
                active_seconds_delta,
            },
            now,
        )
        .await
}

fn infer_content_type(path: &str) -> &'static str {
    let extension = std::path::Path::new(path).extension();
    if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("md")) {
        "text/markdown"
    } else if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("json")) {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::is_permanent_transition_error;
    use crate::error::{DomainError, StoreError};

    #[test]
    fn permanent_errors_cover_transition_and_domain_failures_only() {
        assert!(is_permanent_transition_error(&StoreError::InvalidTransition {
            reason: "unknown next state".to_owned(),
        }));
        assert!(is_permanent_transition_error(&StoreError::Domain(
            DomainError::ArtifactTooLarge {
                path: "plan.md".to_owned(),
                max_bytes: 10,
            },
        )));
        assert!(!is_permanent_transition_error(&StoreError::Backend {
            message: "db blip".to_owned(),
            source: None,
        }));
    }
}
