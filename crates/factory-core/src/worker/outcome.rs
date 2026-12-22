use super::WorkerDeps;
use super::failure_report::{
    EffectiveCommand, FailureEvidence, build_catch_output_payload, build_failure_artifact,
};
use super::output::prepare_task_output;
use crate::dsl_exec;
use crate::error::StoreError;
use crate::model::{ClaimedTask, CostUsd, IdempotencyPolicy, RetryPolicy, TaskOutcome, TaskStatus};
use crate::ports::{
    CompleteTaskTransition, FailTaskTransition, LeaseFence, NewArtifact, NewWorkspaceRevision,
    NextRunAction, RunStore, ScheduleRetryTransition,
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
    pub(super) effective_command: Option<EffectiveCommand>,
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
    /// Per-connection spend (issue #83): debited on retry, catch, and
    /// terminal-fail paths alike, so a failed attempt is never free
    /// against any connection's spend ceiling.
    pub(super) llm_debits: Vec<(uuid::Uuid, CostUsd)>,
    pub(super) retry_policy: Option<RetryPolicy>,
    pub(super) allow_catch: bool,
    pub(super) terminal_status: TaskStatus,
    pub(super) evidence: Option<FailureEvidence<'a>>,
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
        if let Some(next_run_at) = ctx
            .now
            .checked_add_signed(ChronoDuration::milliseconds(delay_ms))
            && next_run_at < claimed.run.wall_clock_deadline_at
        {
            return deps
                .store
                .schedule_retry_fenced(
                    ScheduleRetryTransition {
                        fence: claimed_fence(claimed),
                        next_run_at,
                        error_code: failure.error_code.to_owned(),
                        message: failure.message,
                        cost_delta_usd: failure.cost_delta_usd,
                        active_seconds_delta: ctx.active_delta,
                        llm_debits: failure.llm_debits.clone(),
                    },
                    ctx.now,
                )
                .await;
        }
    }
    if failure.allow_catch
        && let Some(catch_rule) = dsl_exec::matching_catch_rule(ctx.task_state, failure.error_code)
    {
        return transition_to_catch(
            deps,
            claimed,
            ctx,
            CatchTransition {
                target: catch_rule.next.as_str(),
                failure_artifact: catch_rule.failure_artifact.as_deref(),
                error_code: failure.error_code,
                message: failure.message,
                cost_delta_usd: failure.cost_delta_usd,
                llm_debits: failure.llm_debits.clone(),
                evidence: failure.evidence,
            },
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
        failure.llm_debits,
    )
    .await
}

/// Parameters for routing a caught task error to a DSL `Catch` target state.
pub(super) struct CatchTransition<'a> {
    pub(super) target: &'a str,
    pub(super) failure_artifact: Option<&'a str>,
    pub(super) error_code: &'a str,
    pub(super) message: String,
    pub(super) cost_delta_usd: CostUsd,
    pub(super) llm_debits: Vec<(uuid::Uuid, CostUsd)>,
    pub(super) evidence: Option<FailureEvidence<'a>>,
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
    llm_debits: Vec<(uuid::Uuid, CostUsd)>,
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
        llm_debits,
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
    metrics::histogram!("factory_worker_task_active_seconds").record(f64::from(
        u32::try_from(ctx.active_delta).unwrap_or(u32::MAX),
    ));

    if outcome.exit_code != 0 {
        // Exit codes 3/4 are harness/LLM contract codes; only OmpYolo
        // actions produce them. Command exits emit VerificationFailed
        // (while legacy NonZeroExitCode catch/retry rules still match).
        let error_code = match (&ctx.task_state.action, outcome.exit_code) {
            (TaskAction::OmpYolo { .. }, 3) => "CostBudgetExceeded",
            (TaskAction::OmpYolo { .. }, 4) => "OutputSchemaViolation",
            (TaskAction::Command { .. }, _) => "VerificationFailed",
            (TaskAction::OmpYolo { .. } | TaskAction::GitPublish { .. }, _) => "NonZeroExitCode",
        };
        metrics::counter!("factory_worker_tasks_total", "outcome" => error_code).increment(1);
        let message = format!(
            "step `{}` exited with code {}: {}",
            claimed.task.state_name, outcome.exit_code, outcome.stderr
        );
        let evidence = FailureEvidence {
            exit_code: Some(outcome.exit_code),
            stdout: &outcome.stdout,
            stderr: &outcome.stderr,
            command: ctx.effective_command.as_ref(),
        };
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
                llm_debits: outcome.llm_provider_costs.clone(),
                retry_policy: dsl_exec::matching_retry_policy(&ctx.task_state.retry, error_code),
                allow_catch: true,
                terminal_status: TaskStatus::Failed,
                evidence: Some(evidence),
            },
        )
        .await;
    }

    metrics::counter!("factory_worker_tasks_total", "outcome" => "succeeded").increment(1);
    let output_revision = outcome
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
    let llm_debits = outcome.llm_provider_costs.clone();

    let prepared = match prepare_task_output(
        &claimed.task.state_name,
        claimed.task.id,
        &ctx.task_state.action,
        outcome,
    ) {
        Ok(prepared) => prepared,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                claimed,
                cost_delta,
                ctx.active_delta,
                ctx.now,
                err.into(),
                llm_debits.clone(),
            )
            .await;
        }
    };
    let output_json = prepared.output_json;
    let pending_artifacts = prepared.artifacts;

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
                llm_debits.clone(),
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
            llm_debits,
        },
        ctx.now,
    )
    .await
}

/// Completes the current task by routing its error payload to a DSL `Catch` target state.
pub(super) async fn transition_to_catch(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    catch: CatchTransition<'_>,
) -> Result<(), StoreError> {
    let mut artifacts = Vec::new();
    if let Some(path) = catch.failure_artifact {
        match build_failure_artifact(
            path,
            claimed,
            ctx.attempt_number,
            catch.error_code,
            &catch.message,
            catch.evidence.as_ref(),
        ) {
            Ok(artifact) => artifacts.push(artifact),
            Err(err) => {
                return fail_claimed_on_permanent(
                    deps.store.as_ref(),
                    claimed,
                    catch.cost_delta_usd,
                    ctx.active_delta,
                    ctx.now,
                    err.into(),
                    catch.llm_debits.clone(),
                )
                .await;
            }
        }
    }
    let payload = build_catch_output_payload(
        claimed.task.state_name.as_str(),
        catch.error_code,
        &catch.message,
        &artifacts,
    );
    let next = match dsl_exec::resolve_next_action(
        ctx.workflow,
        deps.artifacts.as_ref(),
        claimed,
        dsl_exec::NextTransitionInput {
            next_target: Some(catch.target),
            end: false,
            output_json: payload.clone(),
            use_output_revision: false,
            pending_artifacts: &artifacts,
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
                ctx.active_delta,
                ctx.now,
                err,
                catch.llm_debits.clone(),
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
            artifacts,
            cost_delta_usd: catch.cost_delta_usd,
            active_seconds_delta: ctx.active_delta,
            next,
            llm_debits: catch.llm_debits,
        },
        ctx.now,
    )
    .await
}

pub(super) fn claimed_fence(claimed: &ClaimedTask) -> LeaseFence {
    LeaseFence {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        lease_owner: claimed.lease_owner.clone(),
        lease_epoch: claimed.lease_epoch,
    }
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
                fence: claimed_fence(claimed),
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
    llm_debits: Vec<(uuid::Uuid, CostUsd)>,
) -> Result<(), StoreError> {
    store
        .fail_task_fenced(
            FailTaskTransition {
                fence: claimed_fence(claimed),
                task_status,
                error_code: error_code.to_owned(),
                message,
                cost_delta_usd,
                active_seconds_delta,
                llm_debits,
            },
            now,
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::is_permanent_transition_error;
    use crate::error::{DomainError, StoreError};

    #[test]
    fn permanent_errors_cover_transition_and_domain_failures_only() {
        assert!(is_permanent_transition_error(
            &StoreError::InvalidTransition {
                reason: "unknown next state".to_owned(),
            }
        ));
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
