//! Failure routing for harness errors, including shutdown cancellation.

use super::WorkerDeps;
use crate::dsl_exec;
use crate::error::{HarnessError, HarnessErrorKind, StoreError};
use crate::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, IdempotencyPolicy, TaskAttempt, TaskStatus,
};
use crate::ports::{FinishAttemptRequest, ScheduleRetryTransition};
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
    let finish = FinishAttemptRequest {
        attempt_id: attempt.id,
        fence: claimed_fence(claimed),
        status: if shutdown_cancelled {
            AttemptStatus::Cancelled
        } else {
            AttemptStatus::Failed
        },
        exit_code: None,
        error_kind: Some(AttemptErrorKind::HarnessError),
        llm_provider_id: None,
    };
    retry_transient_commit(
        &deps.config.commit_retry_policy,
        "record_attempt_finished",
        || {
            deps.store
                .record_attempt_finished(finish.clone(), finished_at)
        },
    )
    .await?;

    if shutdown_cancelled
        && handle_shutdown_cancellation(deps, claimed, &ctx, attempt, finished_at).await?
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
    let evidence = ctx.effective_command.as_ref().map(|cmd| FailureEvidence {
        exit_code: None,
        stdout: "",
        stderr: "",
        command: Some(cmd),
    });
    route_task_failure(
        deps,
        claimed,
        &ctx,
        TaskFailure {
            stage,
            error_code: TaskErrorCode::HarnessError,
            message: herr.to_string().into(),
            log: None,
            retry_policy,
            allow_catch: repeatable,
            terminal_status,
            evidence,
        },
    )
    .await
}

/// Worker shutdown cancelled this execution: that is not a task failure.
/// Requeue `SafeToRepeat` tasks for immediate reclaim /// and mark `RequiresReconciliation` tasks `OutcomeUnknown`, which fails the
/// run so it cannot sit `running` with nothing left to execute. Returns `Ok(true)` if the cancellation was handled.
async fn handle_shutdown_cancellation(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    attempt: &TaskAttempt,
    finished_at: DateTime<Utc>,
) -> Result<bool, StoreError> {
    info!(
        run_id = %claimed.run.id,
        task_id = %claimed.task.id,
        attempt = attempt.attempt_number,
        "worker shutdown cancelled task"
    );
    if claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
        && finished_at < claimed.run.wall_clock_deadline_at
    {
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
    if claimed.task.idempotency_policy == IdempotencyPolicy::RequiresReconciliation {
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
        return Ok(true);
    }
    Ok(false)
}
