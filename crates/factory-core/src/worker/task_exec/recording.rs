//! Post-execution attempt recording, spend debiting, change-request persistence, and trace export release.

use chrono::{DateTime, Utc};
use tracing::warn;

use crate::error::{HarnessError, RunStoreError, StoreError};
use crate::ids::{AttemptId, RunId};
use crate::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, TaskAttempt, TaskOutcome,
};
use crate::ports::FinishAttemptRequest;
use crate::worker::WorkerDeps;
use crate::worker::commit::{claimed_fence, retry_transient_commit};
use crate::worker::lease::LeaseHeartbeater;

/// Records a failed attempt, then checks the lease. Returns `true` when the
/// lease was lost (the new owner owns the attempt row; the caller must
/// abort without failing the task).
pub(super) async fn finish_failed_attempt(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    attempt_id: AttemptId,
    error_kind: AttemptErrorKind,
    heartbeater: LeaseHeartbeater,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let finish = FinishAttemptRequest {
        attempt_id,
        fence: claimed_fence(claimed),
        status: AttemptStatus::Failed,
        exit_code: None,
        error_kind: Some(error_kind),
        llm_provider_id: None,
    };
    match retry_transient_commit(
        &deps.config.commit_retry_policy,
        "record_attempt_finished",
        || deps.store.record_attempt_finished(finish.clone(), now),
    )
    .await
    {
        Ok(()) => {}
        Err(RunStoreError::StaleLease { .. }) => {
            let _ = heartbeater.stop_and_check_lost().await;
            return Ok(true);
        }
        Err(err) => return Err(err.into()),
    }
    Ok(heartbeater.stop_and_check_lost().await)
}

/// Best effort: a queued export is otherwise sent after a delay.
pub(super) async fn release_export(deps: &WorkerDeps, attempt_id: AttemptId) {
    if let Err(err) = deps.store.release_attempt_export(attempt_id).await {
        warn!(error = %err, "failed to release the trace export");
    }
}

/// Persists a change-request URL the harness created, unfenced.
pub(super) async fn record_change_request(
    deps: &WorkerDeps,
    run_id: RunId,
    outcome: &Result<TaskOutcome, HarnessError>,
) -> Result<(), StoreError> {
    let Ok(outcome) = outcome else {
        return Ok(());
    };
    let Some(url) = outcome
        .change_request_url
        .as_deref()
        .filter(|url| !url.trim().is_empty())
    else {
        return Ok(());
    };
    let url = url.to_owned();
    let now = deps.clock.now();
    retry_transient_commit(
        &deps.config.commit_retry_policy,
        "record_published_change_request",
        || {
            deps.store
                .record_published_change_request(run_id, &url, now)
        },
    )
    .await
    .map_err(Into::into)
}

/// Persists whatever spend the harness observed, on success or failure.
pub(super) async fn record_spend(
    deps: &WorkerDeps,
    attempt: &TaskAttempt,
    outcome: &Result<TaskOutcome, HarnessError>,
) -> Result<(), StoreError> {
    let (cost_usd, llm_debits) = match outcome {
        Ok(outcome) => (outcome.cost_usd, outcome.llm_provider_costs.as_slice()),
        Err(herr) => (herr.observed_cost_usd(), herr.observed_llm_debits()),
    };
    let cost = cost_usd.unwrap_or(CostUsd::ZERO);
    let now = deps.clock.now();
    retry_transient_commit(
        &deps.config.commit_retry_policy,
        "record_attempt_spend",
        || {
            deps.store
                .record_attempt_spend(attempt.id, cost, llm_debits, now)
        },
    )
    .await
    .map_err(Into::into)
}
