use super::WorkerDeps;
use super::commit::{
    AdvanceSpec, advance_claimed, claimed_fence, fail_claimed_on_permanent, retry_transient_commit,
};
use super::failure_report::{
    EffectiveCommand, FailureEvidence, build_catch_output_payload, build_failure_artifact,
    exit_failure,
};
use super::output::{omp_transcript, prepare_task_output};
use crate::dsl_exec;
use crate::error::StoreError;
use crate::model::{ClaimedTask, IdempotencyPolicy, RetryPolicy, TaskOutcome, TaskStatus};
use crate::ports::{
    FailTaskTransition, FailureMessage, NewArtifact, NewWorkspaceRevision, NextRunAction,
    ScheduleRetryTransition,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_dsl::TaskErrorCode;
use factory_dsl::{TaskAction, TaskState, WorkflowDef};

/// Shared context for recording the outcome or failure of a DSL task state.
pub(super) struct OutcomeContext<'a> {
    pub(super) workflow: &'a WorkflowDef,
    pub(super) task_state: &'a TaskState,
    /// Unique attempt ordinal (log artifact paths).
    pub(super) attempt_number: u32,
    /// Retry ordinal over attempts that really failed; drives
    /// `max_attempts` and backoff, so pre-flight / shutdown /
    /// lost-lease attempts do not consume the retry budget (#386).
    pub(super) retry_attempt_number: u32,
    pub(super) active_delta: u64,
    pub(super) now: DateTime<Utc>,
    pub(super) effective_command: Option<EffectiveCommand>,
}

/// Payload required to commit a fenced task completion transition.
pub(super) struct TaskCompletion {
    pub(super) output_json: serde_json::Value,
    pub(super) output_revision: Option<NewWorkspaceRevision>,
    pub(super) artifacts: Vec<NewArtifact>,
    pub(super) active_seconds_delta: u64,
    pub(super) next: NextRunAction,
}

/// How far an attempt got before it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailureStage {
    /// The harness was never asked to run, so the task had no side effects.
    PreFlight,
    /// The harness was asked to run and may have had side effects.
    Execution,
}

impl FailureStage {
    /// Whether running the task again cannot duplicate a side effect.
    pub(super) const fn is_repeatable(self, policy: IdempotencyPolicy) -> bool {
        match (self, policy) {
            (Self::PreFlight, _) | (Self::Execution, IdempotencyPolicy::SafeToRepeat) => true,
            (Self::Execution, IdempotencyPolicy::RequiresReconciliation) => false,
        }
    }
}

/// Parameters for routing a task failure through retry → catch → fail.
pub(super) struct TaskFailure<'a> {
    pub(super) stage: FailureStage,
    pub(super) error_code: TaskErrorCode,
    pub(super) message: FailureMessage,
    /// Full output that `message` could only excerpt, and the failed
    /// attempt's transcript.
    pub(super) logs: Vec<NewArtifact>,
    pub(super) retry_policy: Option<RetryPolicy>,
    pub(super) allow_catch: bool,
    pub(super) terminal_status: TaskStatus,
    pub(super) evidence: Option<FailureEvidence<'a>>,
}

/// Routes a task failure through the 3-stage pipeline:
/// 1. Retry if the failure `stage` makes the task repeatable, a `retry_policy` is
///    present, attempts remain, and `next_run_at` fits before
///    `wall_clock_deadline_at`.
/// 2. Catch if `allow_catch` and a matching DSL `Catch` rule exists.
/// 3. Fail with `terminal_status`.
pub(super) async fn route_task_failure(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    failure: TaskFailure<'_>,
) -> Result<(), StoreError> {
    if failure.stage.is_repeatable(claimed.task.idempotency_policy)
        && let Some(policy) = failure.retry_policy
        && ctx.retry_attempt_number < policy.max_attempts
    {
        let delay_ms = i64::try_from(policy.next_delay(ctx.retry_attempt_number).as_millis())
            .unwrap_or(60_000);
        if let Some(next_run_at) = ctx
            .now
            .checked_add_signed(ChronoDuration::milliseconds(delay_ms))
            && next_run_at < claimed.run.wall_clock_deadline_at
        {
            let retry = ScheduleRetryTransition {
                fence: claimed_fence(claimed),
                next_run_at,
                error_code: failure.error_code.name().to_owned(),
                message: failure.message,
                artifacts: failure.logs,
                active_seconds_delta: ctx.active_delta,
            };
            return retry_transient_commit(
                &deps.config.commit_retry_policy,
                "schedule_retry_fenced",
                || deps.store.schedule_retry_fenced(retry.clone(), ctx.now),
            )
            .await
            .map_err(Into::into);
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
                logs: failure.logs,
                evidence: failure.evidence,
            },
        )
        .await;
    }
    let failure_transition = FailTaskTransition {
        fence: claimed_fence(claimed),
        task_status: failure.terminal_status,
        error_code: failure.error_code.name().to_owned(),
        message: failure.message,
        artifacts: failure.logs,
        active_seconds_delta: ctx.active_delta,
    };
    retry_transient_commit(&deps.config.commit_retry_policy, "fail_task_fenced", || {
        deps.store
            .fail_task_fenced(failure_transition.clone(), ctx.now)
    })
    .await
    .map_err(Into::into)
}

/// Parameters for routing a caught task error to a DSL `Catch` target state.
pub(super) struct CatchTransition<'a> {
    pub(super) target: &'a str,
    pub(super) failure_artifact: Option<&'a str>,
    pub(super) error_code: TaskErrorCode,
    pub(super) message: FailureMessage,
    pub(super) logs: Vec<NewArtifact>,
    pub(super) evidence: Option<FailureEvidence<'a>>,
}

/// Processes a completed harness outcome: handles non-zero exit codes, persists artifacts,
/// resolves the next DSL action, and commits the fenced completion transition.
#[expect(clippy::too_many_lines)]
pub(super) async fn handle_task_outcome(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: OutcomeContext<'_>,
    outcome: TaskOutcome,
) -> Result<(), StoreError> {
    metrics::histogram!("factory_worker_task_active_seconds").record(f64::from(
        u32::try_from(ctx.active_delta).unwrap_or(u32::MAX),
    ));

    if outcome.exit_code != 0 {
        // The omp contract exit codes map to their own codes; only
        // OmpYolo actions produce them.
        let error_code = match (&ctx.task_state.action, outcome.exit_code) {
            (TaskAction::OmpYolo { .. }, TaskErrorCode::OMP_EXIT_COST_BUDGET_EXCEEDED) => {
                TaskErrorCode::CostBudgetExceeded
            }
            (TaskAction::OmpYolo { .. }, TaskErrorCode::OMP_EXIT_OUTPUT_SCHEMA_VIOLATION) => {
                TaskErrorCode::OutputSchemaViolation
            }
            (TaskAction::Command { .. }, _) => TaskErrorCode::VerificationFailed,
            (TaskAction::OmpYolo { .. } | TaskAction::GitPublish { .. }, _) => {
                TaskErrorCode::NonZeroExitCode
            }
        };
        metrics::counter!("factory_worker_tasks_total", "outcome" => error_code.name())
            .increment(1);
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
                    &deps.config.commit_retry_policy,
                    claimed,
                    ctx.active_delta,
                    ctx.now,
                    err.into(),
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
        // A failed agent step keeps its transcript too: one that is not
        // stored now cannot be recovered later.
        let mut logs: Vec<NewArtifact> = log.into_iter().collect();
        let is_omp = match ctx.task_state.action {
            TaskAction::OmpYolo(_) => true,
            TaskAction::Command(_) | TaskAction::GitPublish(_) => false,
        };
        if is_omp && !outcome.stdout.is_empty() {
            match omp_transcript(
                &claimed.task.state_name,
                claimed.task.id,
                ctx.attempt_number,
                outcome.stdout.clone(),
            ) {
                Ok(transcript) => logs.push(transcript),
                // The step already failed; its failure still has to commit.
                Err(err) => tracing::warn!(error = %err, "failed to keep the transcript"),
            }
        }
        // Honor DSL retry rules before catch/fail, mirroring the harness
        // error path: only SafeToRepeat tasks, within the attempt budget,
        // and only if the retry time stays within the wall-clock deadline.
        return route_task_failure(
            deps,
            claimed,
            &ctx,
            TaskFailure {
                stage: FailureStage::Execution,
                error_code,
                message,
                logs,
                retry_policy: dsl_exec::matching_retry_policy(&ctx.task_state.retry, error_code),
                allow_catch: true,
                terminal_status: TaskStatus::Failed,
                evidence: Some(evidence),
            },
        )
        .await;
    }

    metrics::counter!("factory_worker_tasks_total", "outcome" => "succeeded").increment(1);
    let output_revision =
        outcome
            .published_revision
            .clone()
            .map(|published| NewWorkspaceRevision {
                repo_url: claimed.run.repo_url.clone(),
                base_commit_sha: published.commit,
                revision_ref: published.revision_ref,
                parent_revision_id: claimed.task.input_revision_id,
            });
    let use_output_revision = output_revision.is_some();

    let prepared = match prepare_task_output(
        &claimed.task.state_name,
        claimed.task.id,
        ctx.attempt_number,
        &ctx.task_state.action,
        outcome,
    ) {
        Ok(prepared) => prepared,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                &deps.config.commit_retry_policy,
                claimed,
                ctx.active_delta,
                ctx.now,
                err.into(),
            )
            .await;
        }
    };
    let output_json = prepared.output_json;
    let pending_artifacts = prepared.artifacts;

    advance_claimed(
        deps,
        claimed,
        ctx.workflow,
        AdvanceSpec {
            now: ctx.now,
            next_target: ctx.task_state.next.as_deref(),
            end: ctx.task_state.end,
            use_output_revision,
            active_seconds_delta: ctx.active_delta,
            transition_source: None,
        },
        output_json,
        pending_artifacts,
        |next, output_json, artifacts| TaskCompletion {
            output_json,
            output_revision,
            artifacts,
            active_seconds_delta: ctx.active_delta,
            next,
        },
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
                    &deps.config.commit_retry_policy,
                    claimed,
                    ctx.active_delta,
                    ctx.now,
                    err.into(),
                )
                .await;
            }
        }
    }
    artifacts.extend(catch.logs);
    let payload = build_catch_output_payload(
        claimed.task.state_name.as_str(),
        catch.error_code,
        catch.message.as_str(),
        &artifacts,
    );
    advance_claimed(
        deps,
        claimed,
        ctx.workflow,
        AdvanceSpec {
            now: ctx.now,
            next_target: Some(catch.target),
            end: false,
            use_output_revision: false,
            active_seconds_delta: ctx.active_delta,
            transition_source: None,
        },
        payload,
        artifacts,
        |next, output_json, artifacts| TaskCompletion {
            output_json,
            output_revision: None,
            artifacts,
            active_seconds_delta: ctx.active_delta,
            next,
        },
    )
    .await
}
