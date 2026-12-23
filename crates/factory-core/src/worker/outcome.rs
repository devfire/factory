use super::WorkerDeps;
use super::commit::{claimed_fence, complete_claimed, fail_claimed_on_permanent};
use super::failure_report::{
    EffectiveCommand, FailureEvidence, build_catch_output_payload, build_failure_artifact,
    exit_failure,
};
use super::output::prepare_task_output;
use crate::dsl_exec;
use crate::error::StoreError;
use crate::model::{ClaimedTask, CostUsd, IdempotencyPolicy, RetryPolicy, TaskOutcome, TaskStatus};
use crate::ports::{
    FailTaskTransition, FailureMessage, NewArtifact, NewWorkspaceRevision, NextRunAction,
    ScheduleRetryTransition,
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
    pub(super) message: FailureMessage,
    /// Full output that `message` could only excerpt.
    pub(super) log: Option<NewArtifact>,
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
                        artifacts: failure.log.into_iter().collect(),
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
                log: failure.log,
                cost_delta_usd: failure.cost_delta_usd,
                llm_debits: failure.llm_debits.clone(),
                evidence: failure.evidence,
            },
        )
        .await;
    }
    deps.store
        .fail_task_fenced(
            FailTaskTransition {
                fence: claimed_fence(claimed),
                task_status: failure.terminal_status,
                error_code: failure.error_code.to_owned(),
                message: failure.message,
                artifacts: failure.log.into_iter().collect(),
                cost_delta_usd: failure.cost_delta_usd,
                active_seconds_delta: ctx.active_delta,
                llm_debits: failure.llm_debits,
            },
            ctx.now,
        )
        .await
}

/// Parameters for routing a caught task error to a DSL `Catch` target state.
pub(super) struct CatchTransition<'a> {
    pub(super) target: &'a str,
    pub(super) failure_artifact: Option<&'a str>,
    pub(super) error_code: &'a str,
    pub(super) message: FailureMessage,
    pub(super) log: Option<NewArtifact>,
    pub(super) cost_delta_usd: CostUsd,
    pub(super) llm_debits: Vec<(uuid::Uuid, CostUsd)>,
    pub(super) evidence: Option<FailureEvidence<'a>>,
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
        let (message, log) = match exit_failure(
            claimed,
            ctx.attempt_number,
            outcome.exit_code,
            &outcome.stderr,
        ) {
            Ok(failure) => failure,
            Err(err) => {
                return fail_claimed_on_permanent(
                    deps.store.as_ref(),
                    claimed,
                    cost_delta,
                    ctx.active_delta,
                    ctx.now,
                    err.into(),
                    outcome.llm_provider_costs,
                )
                .await;
            }
        };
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
                log,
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
            catch.message.as_str(),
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
    artifacts.extend(catch.log);
    let payload = build_catch_output_payload(
        claimed.task.state_name.as_str(),
        catch.error_code,
        catch.message.as_str(),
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
