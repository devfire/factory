//! Failure routing for harness errors, including shutdown cancellation.

use super::WorkerDeps;
use crate::dsl_exec;
use crate::error::{HarnessError, HarnessErrorKind, StoreError};
use crate::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, IdempotencyPolicy, TaskAttempt,
    TaskStatus,
};
use crate::ports::ScheduleRetryTransition;
use crate::worker::commit::{claimed_fence, fail_claimed};
use crate::worker::failure_report::FailureEvidence;
use crate::worker::outcome::{OutcomeContext, TaskFailure, route_task_failure};
use chrono::{DateTime, Utc};
use tracing::{info, warn};

pub(super) async fn handle_harness_error(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: OutcomeContext<'_>,
    attempt: &TaskAttempt,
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
    // Carry proxy-observed spend (Timeout/Cancelled) into the attempt row
    // and every run-level debit below: failed attempts are not free.
    let observed_cost = herr.observed_cost_usd();
    let shutdown_cancelled = shutdown_cancelled && matches!(herr.kind, HarnessErrorKind::Cancelled);
    deps.store
        .record_attempt_finished(
            attempt.id,
            claimed.task.id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            if shutdown_cancelled {
                AttemptStatus::Cancelled
            } else {
                AttemptStatus::Failed
            },
            None,
            observed_cost,
            Some(AttemptErrorKind::HarnessError),
            None,
            finished_at,
        )
        .await?;

    if shutdown_cancelled
        && handle_shutdown_cancellation(
            deps,
            claimed,
            &ctx,
            attempt,
            observed_cost,
            herr.observed_llm_debits().to_vec(),
            finished_at,
        )
        .await?
    {
        return Ok(());
    }

    let retry_policy = herr.is_retryable().then(|| {
        dsl_exec::matching_retry_policy(&ctx.task_state.retry, "HarnessError")
            .unwrap_or_else(|| deps.config.retry_policy.clone())
    });
    let safe_to_repeat = claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat;
    let terminal_status = match claimed.task.idempotency_policy {
        IdempotencyPolicy::SafeToRepeat => TaskStatus::Failed,
        IdempotencyPolicy::RequiresReconciliation => TaskStatus::OutcomeUnknown,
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
            error_code: "HarnessError",
            message: herr.to_string().into(),
            log: None,
            cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
            llm_debits: herr.observed_llm_debits().to_vec(),
            retry_policy,
            allow_catch: safe_to_repeat,
            terminal_status,
            evidence,
        },
    )
    .await
}

/// Worker shutdown cancelled this execution: that is not a task failure.
/// Requeue `SafeToRepeat` tasks for immediate reclaim (debiting observed spend)
/// and mark `RequiresReconciliation` tasks `OutcomeUnknown`, which fails the
/// run so it cannot sit `running` with nothing left to execute. Returns `Ok(true)` if the cancellation was handled.
async fn handle_shutdown_cancellation(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    attempt: &TaskAttempt,
    observed_cost: Option<CostUsd>,
    observed_debits: Vec<(uuid::Uuid, CostUsd)>,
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
        deps.store
            .schedule_retry_fenced(
                ScheduleRetryTransition {
                    fence: claimed_fence(claimed),
                    next_run_at: finished_at,
                    error_code: "WorkerShutdown".to_owned(),
                    message: "worker shut down mid-task; requeued for reclaim"
                        .to_owned()
                        .into(),
                    artifacts: Vec::new(),
                    cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
                    active_seconds_delta: ctx.active_delta,
                    llm_debits: observed_debits.clone(),
                },
                finished_at,
            )
            .await?;
        return Ok(true);
    }
    if claimed.task.idempotency_policy == IdempotencyPolicy::RequiresReconciliation {
        fail_claimed(
            deps.store.as_ref(),
            claimed,
            TaskStatus::OutcomeUnknown,
            "WorkerShutdown",
            "worker shut down mid-task; outcome unknown".to_owned(),
            observed_cost.unwrap_or(CostUsd::ZERO),
            ctx.active_delta,
            finished_at,
            observed_debits,
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}
