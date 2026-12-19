use super::WorkerDeps;
use super::lease::LeaseHeartbeater;
use super::outcome::{
    CatchTransition, OutcomeContext, fail_claimed, handle_task_outcome, transition_to_catch,
};
use crate::dsl_exec;
use crate::error::{HarnessError, StoreError};
use crate::ids::ExternalExecutionId;
use crate::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, HarnessCommand, IdempotencyPolicy,
    TaskAttempt, TaskStatus,
};
use crate::ports::ScheduleRetryTransition;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_dsl::{TaskState, WorkflowDef};
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Executes a DSL `Task` state inside the isolated harness under a renewable lease.
// Cohesive attempt lifecycle (record start, run harness, apply outcome); splitting would fragment lease/outcome ordering.
#[allow(clippy::too_many_lines)]
pub(super) async fn execute_dsl_task_state(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &WorkflowDef,
    task_state: &TaskState,
    cancel: CancellationToken,
) -> Result<(), StoreError> {
    let run_id = claimed.run.id;
    let task_id = claimed.task.id;
    let state_name = &claimed.task.state_name;
    let started_at = deps.clock.now();
    // Fresh per execution: `visit_index` is constant across retries/reclaims,
    // and `attempt_number` is only known after `record_attempt_started`,
    // so neither can build a collision-free ID here. Persist the fresh ID
    // via `record_attempt_started` and reuse it for the harness request.
    let external_id = ExternalExecutionId::fresh();
    let attempt = match deps
        .store
        .record_attempt_started(
            task_id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            &external_id,
            started_at,
        )
        .await
    {
        Ok(attempt) => attempt,
        Err(StoreError::BudgetExceeded { reason }) => {
            warn!(
                run_id = %run_id,
                task_id = %task_id,
                reason = %reason,
                "run budget exceeded on attempt start"
            );
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    let req = match dsl_exec::build_task_harness_request(
        deps.config.step_timeout,
        deps.store.as_ref(),
        deps.artifacts.as_ref(),
        claimed,
        task_state,
        &external_id,
    )
    .await
    {
        Ok(req) => req,
        Err(err) => {
            let (error_kind, message) = if let StoreError::BudgetExceeded { reason } = err {
                (AttemptErrorKind::BudgetExceeded, reason)
            } else {
                (AttemptErrorKind::PrepareFailed, err.to_string())
            };
            deps.store
                .record_attempt_finished(
                    attempt.id,
                    claimed.task.id,
                    &claimed.lease_owner,
                    claimed.lease_epoch,
                    AttemptStatus::Failed,
                    None,
                    None,
                    Some(error_kind),
                    None,
                    deps.clock.now(),
                )
                .await?;
            return fail_claimed(
                deps.store.as_ref(),
                claimed,
                TaskStatus::Failed,
                error_kind.as_db_str(),
                message,
                CostUsd::ZERO,
                0,
                deps.clock.now(),
            )
            .await;
        }
    };

    // Tenant LLM credentials resolve at task start (issue #52 Phase 2):
    // load bound rows, decrypt into the request, clamp the omp budget to
    // the smallest in-scope remaining spend ceiling. Failures land in the
    // harness-error path as non-retryable errors.
    let mut req = req;
    let credential_error = match (&deps.llm, &req.command) {
        (
            Some(llm),
            HarnessCommand::OmpYolo {
                model,
                llm_provider_ref,
                ..
            },
        ) => {
            match super::llm_credentials::resolve_task_credentials(
                llm,
                claimed,
                Some(model),
                llm_provider_ref.as_deref(),
                deps.clock.now(),
            )
            .await
            {
                Ok((offers, clamp)) => {
                    req.llm_credentials = offers;
                    if let (Some(clamp), HarnessCommand::OmpYolo { max_cost_usd, .. }) =
                        (clamp, &mut req.command)
                    {
                        *max_cost_usd = (*max_cost_usd).min(clamp);
                    }
                    None
                }
                Err(herr) => Some(herr),
            }
        }
        _ => None,
    };

    info!(
        run_id = %run_id,
        task_id = %task_id,
        state = %state_name,
        external_id = %external_id,
        "executing task in isolated harness"
    );

    let deadline = Instant::now() + deps.config.step_timeout;
    let exec_cancel = cancel.child_token();
    let heartbeater = LeaseHeartbeater::spawn(
        Arc::clone(&deps.store),
        Arc::clone(&deps.clock),
        claimed,
        deps.config.lease_ttl,
        exec_cancel.clone(),
    );

    let outcome_res = match credential_error {
        Some(herr) => Err(herr),
        None => deps.harness.execute(req, deadline, exec_cancel).await,
    };
    if heartbeater.stop_and_check_lost().await {
        warn!(
            run_id = %run_id,
            task_id = %task_id,
            "lease lost during execution; aborting commit"
        );
        return Ok(());
    }

    let finished_at = deps.clock.now();
    // Round up so sub-second executions still consume active time; the
    // wall clock may run slightly backwards on skew, so clamp at zero.
    let elapsed = finished_at - started_at;
    let whole_secs = elapsed.num_seconds().max(0);
    let active_delta =
        u64::try_from(whole_secs + i64::from(elapsed > ChronoDuration::seconds(whole_secs)))
            .unwrap_or(0);

    match outcome_res {
        Ok(outcome) => {
            deps.store
                .record_attempt_finished(
                    attempt.id,
                    claimed.task.id,
                    &claimed.lease_owner,
                    claimed.lease_epoch,
                    AttemptStatus::Completed,
                    Some(outcome.exit_code),
                    outcome.cost_usd,
                    None,
                    outcome.llm_provider_id,
                    finished_at,
                )
                .await?;
            handle_task_outcome(
                deps,
                claimed,
                OutcomeContext {
                    workflow,
                    task_state,
                    attempt_number: attempt.attempt_number,
                    active_delta,
                    now: finished_at,
                },
                outcome,
            )
            .await
        }
        Err(herr) => {
            handle_harness_error(
                deps,
                claimed,
                OutcomeContext {
                    workflow,
                    task_state,
                    attempt_number: attempt.attempt_number,
                    active_delta,
                    now: finished_at,
                },
                &attempt,
                herr,
                cancel.is_cancelled(),
            )
            .await
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_harness_error(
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
    let shutdown_cancelled =
        shutdown_cancelled && matches!(herr, HarnessError::Cancelled { .. });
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

    // Worker shutdown cancelled this execution: that is not a task
    // failure. Requeue `SafeToRepeat` tasks for immediate reclaim
    // (debiting the observed spend) and mark `RequiresReconciliation`
    // tasks `OutcomeUnknown`; the run itself is untouched.
    if shutdown_cancelled {
        info!(
            run_id = %run_id,
            task_id = %task_id,
            attempt = attempt.attempt_number,
            "worker shutdown cancelled task; requeueing for reclaim instead of failing it"
        );
        if claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
            && finished_at < claimed.run.wall_clock_deadline_at
        {
            return deps
                .store
                .schedule_retry_fenced(
                    ScheduleRetryTransition {
                        run_id,
                        task_id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        next_run_at: finished_at,
                        error_code: "WorkerShutdown".to_owned(),
                        message: "worker shut down mid-task; requeued for reclaim".to_owned(),
                        cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
                        active_seconds_delta: ctx.active_delta,
                    },
                    finished_at,
                )
                .await;
        }
        if claimed.task.idempotency_policy == IdempotencyPolicy::RequiresReconciliation {
            return fail_claimed(
                deps.store.as_ref(),
                claimed,
                TaskStatus::OutcomeUnknown,
                "WorkerShutdown",
                "worker shut down mid-task; outcome unknown".to_owned(),
                observed_cost.unwrap_or(CostUsd::ZERO),
                ctx.active_delta,
                finished_at,
            )
            .await;
        }
    }

    let retry_policy = dsl_exec::matching_retry_policy(&ctx.task_state.retry, "HarnessError")
        .unwrap_or_else(|| deps.config.retry_policy.clone());

    if herr.is_retryable()
        && claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
        && attempt.attempt_number < retry_policy.max_attempts
    {
        let delay_ms =
            i64::try_from(retry_policy.next_delay(attempt.attempt_number).as_millis())
                .unwrap_or(60_000);
        let next_run_at = finished_at.checked_add_signed(ChronoDuration::milliseconds(delay_ms));
        if next_run_at.is_some_and(|t| t < claimed.run.wall_clock_deadline_at) {
            let next_run_at = next_run_at.unwrap_or(finished_at);
            return deps
                .store
                .schedule_retry_fenced(
                    ScheduleRetryTransition {
                        run_id,
                        task_id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        next_run_at,
                        error_code: "HarnessError".to_owned(),
                        message: herr.to_string(),
                        cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
                        active_seconds_delta: ctx.active_delta,
                    },
                    finished_at,
                )
                .await;
        }
    }

    if claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
        && let Some(catch_target) = dsl_exec::matching_catch_target(ctx.task_state, "HarnessError")
    {
        return transition_to_catch(
            deps,
            claimed,
            ctx.workflow,
            CatchTransition {
                target: catch_target,
                error_code: "HarnessError",
                message: herr.to_string(),
                cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
                active_seconds_delta: ctx.active_delta,
            },
            finished_at,
        )
        .await;
    }

    let task_status = match claimed.task.idempotency_policy {
        IdempotencyPolicy::SafeToRepeat => TaskStatus::Failed,
        IdempotencyPolicy::RequiresReconciliation => TaskStatus::OutcomeUnknown,
    };
    fail_claimed(
        deps.store.as_ref(),
        claimed,
        task_status,
        "HarnessError",
        herr.to_string(),
        observed_cost.unwrap_or(CostUsd::ZERO),
        ctx.active_delta,
        finished_at,
    )
    .await
}
