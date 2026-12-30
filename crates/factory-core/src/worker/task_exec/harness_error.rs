//! Failure routing for harness errors, including shutdown cancellation.

use super::WorkerDeps;
use crate::dsl_exec;
use crate::error::{HarnessError, HarnessErrorKind, RunStoreError, StoreError};
use crate::ids::RelativeArtifactPath;
use crate::model::{AttemptErrorKind, AttemptStatus, ClaimedTask, TaskAttempt, TaskStatus};
use crate::ports::{FinishAttemptRequest, NewArtifact, ScheduleRetryTransition};
use crate::worker::commit::{claimed_fence, fail_claimed, retry_transient_commit};
use crate::worker::failure_report::FailureEvidence;
use crate::worker::outcome::{FailureStage, OutcomeContext, TaskFailure, route_task_failure};
use chrono::{DateTime, Utc};
use factory_dsl::TaskErrorCode;
use tracing::{info, warn};

pub(super) async fn handle_harness_error(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: OutcomeContext<'_>,
    attempt: &TaskAttempt,
    stage: FailureStage,
    herr: HarnessError,
    shutdown_cancelled: bool,
) -> Result<(), StoreError> {
    let run_id = claimed.run.id;
    let task_id = claimed.task.id;
    let finished_at: DateTime<Utc> = ctx.now;

    warn!(
        run_id = %run_id,
        task_id = %task_id,
        attempt = attempt.attempt_number,
        error = %herr,
        "harness execution failed"
    );
    let shutdown_cancelled = shutdown_cancelled && matches!(herr.kind, HarnessErrorKind::Cancelled);
    // Pre-flight failures (credential, grant, skills, MCP, sandbox
    // launch) never invoked the harness: record `PrepareFailed` so the
    // store excludes them from `max_agent_invocations` and from the
    // retry-attempt count (#386). Execution-phase failures stay
    // `HarnessError` and are counted.
    let error_kind = match stage {
        FailureStage::PreFlight => AttemptErrorKind::PrepareFailed,
        FailureStage::Execution => AttemptErrorKind::HarnessError,
    };
    let finish = FinishAttemptRequest {
        attempt_id: attempt.id,
        fence: claimed_fence(claimed),
        status: if shutdown_cancelled {
            AttemptStatus::Cancelled
        } else {
            AttemptStatus::Failed
        },
        exit_code: None,
        error_kind: Some(error_kind),
        llm_provider_id: None,
    };
    match retry_transient_commit(
        &deps.config.commit_retry_policy,
        "record_attempt_finished",
        || {
            deps.store
                .record_attempt_finished(finish.clone(), finished_at)
        },
    )
    .await
    {
        // Lease fenced (e.g. cancelled) while the step failed: not ours
        // any more, not a worker error (and not a drain failure).
        Err(RunStoreError::StaleLease { .. }) => {
            info!(
                run_id = %run_id,
                task_id = %task_id,
                "lease lost when recording failed attempt; aborting commit"
            );
            return Ok(());
        }
        Err(err) => return Err(err.into()),
        Ok(()) => {}
    }

    if shutdown_cancelled
        && handle_shutdown_cancellation(deps, claimed, &ctx, attempt, stage, finished_at).await?
    {
        return Ok(());
    }

    let retry_policy = herr.is_retryable().then(|| {
        dsl_exec::matching_retry_policy(&ctx.task_state.retry, TaskErrorCode::HarnessError)
            .unwrap_or_else(|| deps.config.retry_policy.clone())
    });
    let repeatable = stage.is_repeatable(claimed.task.idempotency_policy);
    let terminal_status = if repeatable {
        TaskStatus::Failed
    } else {
        TaskStatus::OutcomeUnknown
    };
    // Captured output rides on the error (#334.2): a resource-limit
    // breach must not discard the step's stdout/stderr/exit code.
    let output = herr.output.as_deref();
    let has_output = output
        .is_some_and(|o| o.exit_code.is_some() || !o.stdout.is_empty() || !o.stderr.is_empty());
    let evidence = (ctx.effective_command.is_some() || has_output).then_some(FailureEvidence {
        exit_code: output.and_then(|o| o.exit_code),
        stdout: output.map_or("", |o| o.stdout.as_str()),
        stderr: output.map_or("", |o| o.stderr.as_str()),
        command: ctx.effective_command.as_ref(),
    });
    let log = captured_output_log(claimed.task.id, attempt.attempt_number, &herr);
    route_task_failure(
        deps,
        claimed,
        &ctx,
        TaskFailure {
            stage,
            error_code: TaskErrorCode::HarnessError,
            message: herr.to_string().into(),
            logs: log.into_iter().collect(),
            retry_policy,
            allow_catch: repeatable,
            terminal_status,
            evidence,
        },
    )
    .await
}

/// Builds the downloadable log artifact for a harness failure that
/// carried captured output, mirroring `exit_failure` for non-zero
/// exits. Returns `None` when there is no output or the combined
/// output exceeds the artifact size limit (the failure evidence
/// excerpts are still stored via the catch path).
fn captured_output_log(
    task_id: crate::ids::TaskId,
    attempt_number: u32,
    herr: &HarnessError,
) -> Option<NewArtifact> {
    let output = herr.output.as_deref()?;
    if output.stdout.is_empty() && output.stderr.is_empty() {
        return None;
    }
    let mut body = String::new();
    if !output.stdout.is_empty() {
        body.push_str("--- stdout ---\n");
        body.push_str(&output.stdout);
        if !output.stdout.ends_with('\n') {
            body.push('\n');
        }
    }
    if !output.stderr.is_empty() {
        body.push_str("--- stderr ---\n");
        body.push_str(&output.stderr);
    }
    let path = format!("logs/{task_id}-attempt-{attempt_number}.log");
    let rel_path = RelativeArtifactPath::parse(&path).ok()?;
    match NewArtifact::new(rel_path, "text/plain; charset=utf-8", body.into_bytes()) {
        Ok(artifact) => Some(artifact),
        Err(err) => {
            warn!(task_id = %task_id, error = %err, "captured output log exceeds artifact limit; storing evidence excerpts only");
            None
        }
    }
}

/// Worker shutdown cancelled this execution: that is not a task failure.
/// Requeue repeatable tasks (`SafeToRepeat`, or `RequiresReconciliation`
/// still in `PreFlight` before any side effect started, #430) for immediate
/// reclaim, and mark non-repeatable tasks `OutcomeUnknown`, which fails the
/// run so it cannot sit `running` with nothing left to execute. Returns
/// `Ok(true)` if the cancellation was handled.
async fn handle_shutdown_cancellation(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    attempt: &TaskAttempt,
    stage: FailureStage,
    finished_at: DateTime<Utc>,
) -> Result<bool, StoreError> {
    info!(
        run_id = %claimed.run.id,
        task_id = %claimed.task.id,
        attempt = attempt.attempt_number,
        "worker shutdown cancelled task"
    );
    if stage.is_repeatable(claimed.task.idempotency_policy) {
        if finished_at < claimed.run.wall_clock_deadline_at {
            let retry = ScheduleRetryTransition {
                fence: claimed_fence(claimed),
                next_run_at: finished_at,
                error_code: TaskErrorCode::WorkerShutdown.name().to_owned(),
                message: "worker shut down mid-task; requeued for reclaim"
                    .to_owned()
                    .into(),
                artifacts: Vec::new(),
                active_seconds_delta: ctx.active_delta,
            };
            retry_transient_commit(
                &deps.config.commit_retry_policy,
                "schedule_retry_fenced",
                || deps.store.schedule_retry_fenced(retry.clone(), finished_at),
            )
            .await?;
            return Ok(true);
        }
        return Ok(false);
    }
    fail_claimed(
        deps.store.as_ref(),
        &deps.config.commit_retry_policy,
        claimed,
        TaskStatus::OutcomeUnknown,
        TaskErrorCode::WorkerShutdown,
        "worker shut down mid-task; outcome unknown".to_owned(),
        ctx.active_delta,
        finished_at,
    )
    .await?;
    Ok(true)
}
