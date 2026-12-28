//! Fenced task commits: completion, failure, and permanent-error handling.

use super::outcome::TaskCompletion;
use crate::error::StoreError;
use crate::model::{ClaimedTask, TaskStatus};
use crate::ports::{CompleteTaskTransition, FailTaskTransition, LeaseFence, RunWorkerStore};
use chrono::{DateTime, Utc};
use factory_dsl::TaskErrorCode;

pub(super) fn claimed_fence(claimed: &ClaimedTask) -> LeaseFence {
    LeaseFence {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        lease_owner: claimed.lease_owner.clone(),
        lease_epoch: claimed.lease_epoch,
    }
}

/// Commits a completion. A result the database rejects as invalid can never
/// be stored, so the task is failed rather than left
/// to be re-executed after lease expiry.
pub(super) async fn complete_claimed(
    store: &dyn RunWorkerStore,
    claimed: &ClaimedTask,
    completion: TaskCompletion,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let active_seconds_delta = completion.active_seconds_delta;
    let result = store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: claimed_fence(claimed),
                output_json: completion.output_json,
                output_revision: completion.output_revision,
                artifacts: completion.artifacts,
                active_seconds_delta,
                next: completion.next,
            },
            now,
        )
        .await;
    match result {
        Err(err @ StoreError::InvalidData { .. }) => {
            fail_claimed(
                store,
                claimed,
                TaskStatus::Failed,
                TaskErrorCode::InvalidData,
                err.to_string(),
                active_seconds_delta,
                now,
            )
            .await
        }
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fail_claimed(
    store: &dyn RunWorkerStore,
    claimed: &ClaimedTask,
    task_status: TaskStatus,
    error_code: TaskErrorCode,
    message: String,
    active_seconds_delta: u64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    fail_claimed_custom(
        store,
        claimed,
        task_status,
        error_code.name(),
        message,
        active_seconds_delta,
        now,
    )
    .await
}

/// Fails a claimed task with a workflow-authored error code (a `fail`
/// state's `error_code`), which is free-form text rather than a
/// worker-emitted `TaskErrorCode`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn fail_claimed_custom(
    store: &dyn RunWorkerStore,
    claimed: &ClaimedTask,
    task_status: TaskStatus,
    error_code: &str,
    message: String,
    active_seconds_delta: u64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    store
        .fail_task_fenced(
            FailTaskTransition {
                fence: claimed_fence(claimed),
                task_status,
                error_code: error_code.to_owned(),
                message: message.into(),
                artifacts: Vec::new(),
                active_seconds_delta,
            },
            now,
        )
        .await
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
        StoreError::InvalidTransition { .. }
            | StoreError::InvalidData { .. }
            | StoreError::Domain(_)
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
    store: &dyn RunWorkerStore,
    claimed: &ClaimedTask,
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
        TaskErrorCode::ArtifactTooLarge
    } else {
        TaskErrorCode::InvalidTransition
    };
    let message = err.to_string();
    fail_claimed(
        store,
        claimed,
        TaskStatus::Failed,
        error_code,
        message,
        active_seconds_delta,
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
