mod harness_error;
mod preflight;
mod recording;
mod repository;
mod skills;

use self::harness_error::handle_harness_error;
use self::preflight::{retry_transient_preflight, run_preflight};
use self::recording::{finish_failed_attempt, record_change_request, record_spend, release_export};
use super::WorkerDeps;
use super::commit::{claimed_fence, fail_claimed, retry_transient_commit};
use super::failure_report::EffectiveCommand;
use super::lease::LeaseHeartbeater;
use super::live_output::LiveOutput;
use super::outcome::{FailureStage, OutcomeContext, handle_task_outcome};
use super::trace_writer::TraceWriter;
use crate::dsl_exec;
use crate::error::{HarnessErrorKind, RunStoreError, StoreError};
use crate::ids::ExternalExecutionId;
use crate::model::{
    AttemptErrorKind, AttemptKind, AttemptStatus, ClaimedTask, HarnessCommand, TaskStatus,
};
use crate::ports::FinishAttemptRequest;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_dsl::{TaskAction, TaskErrorCode, TaskState, WorkflowDef};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Executes a DSL `Task` state inside the isolated harness under a renewable lease.
// Cohesive attempt lifecycle (record start, run harness, apply outcome); splitting would fragment lease/outcome ordering.
#[expect(clippy::too_many_lines)]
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
    let attempt_kind = match &task_state.action {
        TaskAction::OmpYolo(_) => AttemptKind::Agent,
        TaskAction::Command(_) | TaskAction::GitPublish(_) => AttemptKind::NonAgent,
    };
    let attempt = match deps
        .store
        .record_attempt_started(
            &claimed_fence(claimed),
            &external_id,
            attempt_kind,
            started_at,
        )
        .await
    {
        Ok(attempt) => attempt,
        Err(RunStoreError::BudgetExceeded { reason }) => {
            warn!(
                run_id = %run_id,
                task_id = %task_id,
                reason = %reason,
                "run budget exceeded on attempt start"
            );
            return Ok(());
        }
        Err(err) if err.is_transient() => {
            return retry_transient_preflight(deps, claimed, workflow, task_state, 0, 0, &err)
                .await;
        }
        Err(err) => return Err(err.into()),
    };

    // Heartbeater starts NOW, before any pre-flight I/O (artifact loads,
    // credential loads, STS), so a slow pre-flight cannot outlive the
    // lease and the task be reclaimed while still preparing.
    let exec_cancel = cancel.child_token();
    let heartbeater = LeaseHeartbeater::spawn(
        Arc::clone(&deps.store),
        claimed,
        deps.config.lease_ttl,
        exec_cancel.clone(),
        &deps.events,
    );
    let mut step_timeout =
        effective_step_timeout(claimed, deps.config.step_timeout, deps.clock.now());
    if step_timeout.is_zero() {
        let lease_lost = finish_failed_attempt(
            deps,
            claimed,
            attempt.id,
            AttemptErrorKind::BudgetExceeded,
            heartbeater,
            deps.clock.now(),
        )
        .await?;
        if lease_lost {
            warn!(
                run_id = %run_id,
                task_id = %task_id,
                "lease lost during budget check; aborting commit"
            );
            return Ok(());
        }
        return fail_claimed(
            deps.store.as_ref(),
            &deps.config.commit_retry_policy,
            claimed,
            TaskStatus::Failed,
            TaskErrorCode::from(AttemptErrorKind::BudgetExceeded),
            "no remaining wall-clock or active-seconds budget for task execution".to_owned(),
            0,
            deps.clock.now(),
        )
        .await;
    }

    let req = match dsl_exec::build_task_harness_request(
        step_timeout,
        deps.queries.as_ref(),
        deps.artifacts.as_ref(),
        claimed,
        workflow.default_max_output_bytes,
        task_state,
        &external_id,
    )
    .await
    {
        Ok(req) => req,
        Err(err) => {
            if matches!(err, RunStoreError::StaleLease { .. }) {
                // Lease already lost: abort without failing the task; the
                // new owner owns the attempt row.
                let _ = heartbeater.stop_and_check_lost().await;
                return Ok(());
            }
            let (error_kind, message) = if let RunStoreError::BudgetExceeded { reason } = &err {
                (AttemptErrorKind::BudgetExceeded, reason.clone())
            } else {
                (AttemptErrorKind::PrepareFailed, err.to_string())
            };
            let lease_lost = finish_failed_attempt(
                deps,
                claimed,
                attempt.id,
                error_kind,
                heartbeater,
                deps.clock.now(),
            )
            .await?;
            if lease_lost {
                warn!(
                    run_id = %run_id,
                    task_id = %task_id,
                    "lease lost during pre-flight; aborting commit"
                );
                return Ok(());
            }
            if err.is_transient() {
                return retry_transient_preflight(
                    deps,
                    claimed,
                    workflow,
                    task_state,
                    attempt.attempt_number,
                    attempt.retry_attempt_number,
                    &err,
                )
                .await;
            }
            return fail_claimed(
                deps.store.as_ref(),
                &deps.config.commit_retry_policy,
                claimed,
                TaskStatus::Failed,
                TaskErrorCode::from(error_kind),
                message,
                0,
                deps.clock.now(),
            )
            .await;
        }
    };

    // Tenant LLM credentials resolve at task start (issue #52 Phase 2):
    // load bound rows, decrypt into the request, clamp the omp budget to
    // the smallest in-scope remaining spend ceiling. Failures land in the
    // harness-error path (retryable transient vs non-retryable decrypt /
    // config errors); the heartbeater is already running at this point.
    let mut req = req;
    // Fail closed (issue #83): an OmpYolo task on a worker without LLM
    // execution deps must never fall through to deployment-global env
    // keys — especially when it pins `llm_provider_ref`. `build_worker`
    // always wires execution deps now; this is the defence in depth for
    // any other construction path.
    let preflight_error = run_preflight(deps, claimed, &attempt, &mut req, step_timeout)
        .await
        .err();

    if preflight_error.is_some() {
        // No spend is recorded on this path, so the step-start spend
        // reservation (issue #524) would never be settled here — the
        // sweep is only a backstop. The LLM stage may have succeeded
        // before a later pre-flight stage failed.
        if let Some(llm) = &deps.llm {
            llm.release_reservations(attempt.id, deps.clock.now()).await;
        }
    } else if let Some(expires_at) =
        super::llm_credentials::min_federated_expiry(&req.llm_credentials)
    {
        // A federated credential is assumed up-front (in pre-flight
        // above) but the step clock starts now, so the session can run
        // out before the step deadline (issue #525). Cap the step at
        // the earliest credential expiry, as the MCP path warns for
        // tokens that expire before the step timeout.
        let remaining = match expires_at.signed_duration_since(deps.clock.now()).to_std() {
            Ok(remaining) if !remaining.is_zero() => remaining,
            _ => Duration::ZERO,
        };
        if remaining < step_timeout {
            warn!(
                run_id = %run_id,
                task_id = %task_id,
                remaining_secs = remaining.as_secs(),
                step_timeout_secs = step_timeout.as_secs(),
                "federated LLM credential expires before step deadline; shortening step to credential expiry"
            );
            step_timeout = remaining;
            if let HarnessCommand::OmpYolo { max_time, .. } = &mut req.command {
                *max_time = (*max_time).min(step_timeout);
            }
        }
    }

    info!(
        run_id = %run_id,
        task_id = %task_id,
        state = %state_name,
        external_id = %external_id,
        "executing task in isolated harness"
    );

    let deadline = Instant::now() + step_timeout;

    let effective_command = EffectiveCommand::from_harness_command(&req.command);

    let (stage, outcome_res) = if let Some(herr) = preflight_error {
        (FailureStage::PreFlight, Err(herr))
    } else {
        let live = LiveOutput::start(deps, claimed, attempt.id, &req.command, exec_cancel.clone());
        let trace = TraceWriter::start(deps, attempt.id);
        let executed = deps
            .harness
            .execute(req, deadline, exec_cancel, live.sink(), trace.sink())
            .await;
        // A failure before any side effect (e.g. a transient forge error
        // minting the publish token, #296, or a cancel/timeout during
        // checkout, #430) is pre-flight: a `RequiresReconciliation` step
        // may retry, requeue, or catch it instead of ending as
        // `OutcomeUnknown`.
        let stage = match &executed {
            Err(err)
                if !err.side_effect_started
                    && matches!(
                        err.kind,
                        HarnessErrorKind::LaunchFailed { .. }
                            | HarnessErrorKind::WorkspaceFailed { .. }
                            | HarnessErrorKind::Timeout
                            | HarnessErrorKind::Cancelled
                    ) =>
            {
                FailureStage::PreFlight
            }
            _ => FailureStage::Execution,
        };
        // Debit before flushing live output and trace: each flush has its
        // own 5s limit and can hang on a slow store, and the post-cancel
        // drain window is only 5s, so debiting after them can lose the
        // spend of a cancelled step entirely (#454). Flushes still run
        // while the attempt holds the lease, even if debiting failed.
        let spend_res = record_spend(deps, &attempt, &executed).await;
        // The recorded spend (in the PG store) already settled the
        // reservation in the same transaction; settle again so any
        // store without that atomicity (and as a belt-and-braces
        // idempotent no-op otherwise) never leaks it (issue #524).
        if let Some(llm) = &deps.llm {
            llm.release_reservations(attempt.id, deps.clock.now()).await;
        }
        // A pull request the harness created exists even if the run was
        // cancelled in the meantime: record its URL unfenced, like
        // spend, before the lease check below discards the outcome.
        let cr_res = record_change_request(deps, run_id, &executed).await;
        live.finish().await;
        trace.finish().await;
        if let Err(err) = spend_res {
            let _ = heartbeater.stop_and_check_lost().await;
            return Err(err);
        }
        if let Err(err) = cr_res {
            let _ = heartbeater.stop_and_check_lost().await;
            return Err(err);
        }
        (stage, executed)
    };
    // Spend was already debited above, before the lease check: it counts
    // even if this worker lost the right to commit the outcome. The
    // heartbeater keeps running until the commit below has succeeded, so
    // a transient store error cannot expire the lease and discard the
    // finished work.
    if heartbeater.is_lost() {
        warn!(
            run_id = %run_id,
            task_id = %task_id,
            "lease lost during execution; aborting commit"
        );
        let _ = heartbeater.stop_and_check_lost().await;
        release_export(deps, attempt.id).await;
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

    let result = match outcome_res {
        Ok(outcome) => {
            let finish = FinishAttemptRequest {
                attempt_id: attempt.id,
                fence: claimed_fence(claimed),
                status: AttemptStatus::Completed,
                exit_code: Some(outcome.exit_code),
                error_kind: None,
                llm_provider_id: outcome.llm_provider_id,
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
                // Lease fenced (e.g. cancelled) while the step finished:
                // not ours any more, not a worker error.
                Err(RunStoreError::StaleLease { .. }) => {
                    info!(
                        run_id = %run_id,
                        task_id = %task_id,
                        "lease lost when recording finished attempt; aborting commit"
                    );
                    Ok(())
                }
                Err(err) => Err(err.into()),
                Ok(()) => {
                    handle_task_outcome(
                        deps,
                        claimed,
                        OutcomeContext {
                            workflow,
                            task_state,
                            attempt_number: attempt.attempt_number,
                            retry_attempt_number: attempt.retry_attempt_number,
                            active_delta,
                            now: finished_at,
                            effective_command,
                        },
                        outcome,
                    )
                    .await
                }
            }
        }
        Err(herr) => {
            handle_harness_error(
                deps,
                claimed,
                OutcomeContext {
                    workflow,
                    task_state,
                    attempt_number: attempt.attempt_number,
                    retry_attempt_number: attempt.retry_attempt_number,
                    active_delta,
                    now: finished_at,
                    effective_command,
                },
                &attempt,
                stage,
                herr,
                cancel.is_cancelled(),
            )
            .await
        }
    };
    // Spans, spend and transcript are stored: export the attempt now.
    release_export(deps, attempt.id).await;
    // The commit (including its transient retries) is done; only now
    // stop renewing the lease. If it was lost in the meantime the
    // fenced commit already failed safely.
    let _ = heartbeater.stop_and_check_lost().await;
    result
}

/// Clamps the configured step timeout to the remaining wall-clock and
/// active-seconds budgets so one task cannot overshoot its run by up to
/// the full step timeout.
fn effective_step_timeout(
    claimed: &ClaimedTask,
    configured: Duration,
    now: DateTime<Utc>,
) -> Duration {
    let wall_ms = claimed
        .run
        .wall_clock_deadline_at
        .signed_duration_since(now)
        .num_milliseconds()
        .max(0);
    let wall = Duration::from_millis(u64::try_from(wall_ms).unwrap_or(u64::MAX));
    let active = Duration::from_secs(
        claimed
            .run
            .limits
            .max_active_seconds()
            .saturating_sub(claimed.run.active_seconds),
    );
    configured.min(wall).min(active)
}

#[cfg(test)]
mod tests;
