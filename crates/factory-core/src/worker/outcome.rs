use super::WorkerDeps;
use crate::dsl_exec;
use crate::error::StoreError;
use crate::model::{ClaimedTask, CostUsd, IdempotencyPolicy, RetryPolicy, TaskOutcome, TaskStatus};
use crate::ports::{
    CompleteTaskTransition, FailTaskTransition, NewArtifact, NewWorkspaceRevision, NextRunAction,
    RunStore, ScheduleRetryTransition,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_dsl::{TaskAction, TaskState, WorkflowDef};

/// Shared context for recording the outcome or failure of a DSL task state.
pub(super) struct OutcomeContext<'a> {
    pub(super) workflow: &'a WorkflowDef,
    pub(super) task_state: &'a TaskState,
    pub(super) attempt_number: u32,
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
    /// Per-connection known spend debited in the completion transaction
    /// (issue #52 Phase 2); empty for caught-error completions.
    pub(super) llm_debits: Vec<(uuid::Uuid, CostUsd)>,
}

/// Parameters for routing a task failure through retry → catch → fail.
pub(super) struct TaskFailure<'a> {
    pub(super) error_code: &'a str,
    pub(super) message: String,
    pub(super) cost_delta_usd: CostUsd,
    pub(super) retry_policy: Option<RetryPolicy>,
    pub(super) allow_catch: bool,
    pub(super) terminal_status: TaskStatus,
}

/// Routes a task failure through the 3-stage pipeline:
/// 1. Retry if `SafeToRepeat`, a `retry_policy` is present, attempts remain, and
///    `next_run_at` fits before `wall_clock_deadline_at`.
/// 2. Catch if `allow_catch` and a matching DSL `Catch` rule exists.
/// 3. Fail with `terminal_status`.
pub(super) async fn route_task_failure(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    failure: TaskFailure<'_>,
) -> Result<(), StoreError> {
    if claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
        && let Some(policy) = failure.retry_policy
        && ctx.attempt_number < policy.max_attempts
    {
        let delay_ms =
            i64::try_from(policy.next_delay(ctx.attempt_number).as_millis()).unwrap_or(60_000);
        if let Some(next_run_at) = ctx.now.checked_add_signed(ChronoDuration::milliseconds(delay_ms))
            && next_run_at < claimed.run.wall_clock_deadline_at
        {
            return deps
                .store
                .schedule_retry_fenced(
                    ScheduleRetryTransition {
                        run_id: claimed.run.id,
                        task_id: claimed.task.id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        next_run_at,
                        error_code: failure.error_code.to_owned(),
                        message: failure.message,
                        cost_delta_usd: failure.cost_delta_usd,
                        active_seconds_delta: ctx.active_delta,
                    },
                    ctx.now,
                )
                .await;
        }
    }
    if failure.allow_catch
        && let Some(catch_target) = dsl_exec::matching_catch_target(ctx.task_state, failure.error_code)
    {
        return transition_to_catch(
            deps,
            claimed,
            ctx.workflow,
            CatchTransition {
                target: catch_target,
                error_code: failure.error_code,
                message: failure.message,
                cost_delta_usd: failure.cost_delta_usd,
                active_seconds_delta: ctx.active_delta,
            },
            ctx.now,
        )
        .await;
    }
    fail_claimed(
        deps.store.as_ref(),
        claimed,
        failure.terminal_status,
        failure.error_code,
        failure.message,
        failure.cost_delta_usd,
        ctx.active_delta,
        ctx.now,
    )
    .await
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
#[allow(clippy::too_many_lines)]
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
        // Exit codes 3/4 are harness/LLM contract codes; only OmpYolo
        // actions produce them. Command/GitPublish exits are plain
        // non-zero failures regardless of the numeric code.
        let error_code = match (&ctx.task_state.action, outcome.exit_code) {
            (TaskAction::OmpYolo { .. }, 3) => "CostBudgetExceeded",
            (TaskAction::OmpYolo { .. }, 4) => "OutputSchemaViolation",
            _ => "NonZeroExitCode",
        };
        metrics::counter!("factory_worker_tasks_total", "outcome" => error_code).increment(1);
        let message = format!(
            "step `{}` exited with code {}: {}",
            claimed.task.state_name, outcome.exit_code, outcome.stderr
        );
        // Honor DSL retry rules before catch/fail, mirroring the harness
        // error path: only SafeToRepeat tasks, within the attempt budget,
        // and only if the retry time stays within the wall-clock deadline.
        return route_task_failure(
            deps,
            claimed,
            &ctx,
            TaskFailure {
                error_code,
                message,
                cost_delta_usd: cost_delta,
                retry_policy: dsl_exec::matching_retry_policy(&ctx.task_state.retry, error_code),
                allow_catch: true,
                terminal_status: TaskStatus::Failed,
            },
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
        "change_request_url": outcome.change_request_url,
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
            llm_debits: outcome.llm_provider_costs,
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
            llm_debits: Vec::new(),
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
                llm_debits: completion.llm_debits,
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
                llm_debits: Vec::new(),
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
