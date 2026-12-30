//! Fenced task commits: completion, failure, and permanent-error handling.

use super::outcome::TaskCompletion;
use crate::error::{RunStoreError, StoreError};
use crate::model::{ClaimedTask, RetryPolicy, TaskStatus};
use crate::ports::{CompleteTaskTransition, FailTaskTransition, LeaseFence, RunWorkerStore};
use chrono::{DateTime, Utc};
use factory_dsl::TaskErrorCode;
use std::future::Future;
use tracing::warn;

pub(super) fn claimed_fence(claimed: &ClaimedTask) -> LeaseFence {
    LeaseFence {
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        lease_owner: claimed.lease_owner.clone(),
        lease_epoch: claimed.lease_epoch,
    }
}

/// Retries a post-execution store call on transient errors, with bounded
/// backoff. By the time these calls run the harness has already finished,
/// so giving up on one transient error would discard the completed work:
/// the lease would expire and the task would re-execute (paid twice) or,
/// for `RequiresReconciliation` steps, be marked `OutcomeUnknown`.
///
/// The caller keeps the lease heartbeater running across the retries, so
/// the lease cannot expire mid-commit while the store is reachable again.
/// A `StaleLease` after a transient error is treated as already done: the
/// earlier attempt may have committed but lost its reply, and the fence
/// now rejects the repeat because the task is no longer running under
/// this lease. If the lease was genuinely taken over, aborting here is
/// also correct, because the new owner owns the task.
pub(super) async fn retry_transient_commit<F, Fut>(
    policy: &RetryPolicy,
    operation: &str,
    mut op: F,
) -> Result<(), RunStoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), RunStoreError>>,
{
    let max_attempts = policy.max_attempts.max(1);
    let mut attempt: u32 = 1;
    let mut saw_transient = false;
    loop {
        match op().await {
            Ok(()) => return Ok(()),
            Err(RunStoreError::StaleLease { .. }) if saw_transient => return Ok(()),
            Err(err) if err.is_transient() && attempt < max_attempts => {
                saw_transient = true;
                warn!(
                    operation,
                    attempt,
                    error = %err,
                    "transient store error during post-execution commit; retrying"
                );
                tokio::time::sleep(policy.next_delay(attempt)).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Commits a completion. A result the database rejects as invalid can never
/// be stored, so the task is failed rather than left
/// to be re-executed after lease expiry.
pub(super) async fn complete_claimed(
    store: &dyn RunWorkerStore,
    commit_retry: &RetryPolicy,
    claimed: &ClaimedTask,
    completion: TaskCompletion,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let active_seconds_delta = completion.active_seconds_delta;
    let transition = CompleteTaskTransition {
        fence: claimed_fence(claimed),
        output_json: completion.output_json,
        output_revision: completion.output_revision,
        artifacts: completion.artifacts,
        active_seconds_delta,
        next: completion.next,
    };
    let result = retry_transient_commit(commit_retry, "complete_task_fenced", || {
        store.complete_task_fenced(transition.clone(), now)
    })
    .await
    .map_err(Into::into);
    match result {
        Err(err @ StoreError::InvalidData { .. }) => {
            fail_claimed(
                store,
                commit_retry,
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

/// Scalar transition parameters for [`advance_claimed`]: when the
/// transition happens, where it goes, and how much active time to charge.
pub(super) struct AdvanceSpec<'a> {
    pub(super) now: DateTime<Utc>,
    pub(super) next_target: Option<&'a str>,
    pub(super) end: bool,
    pub(super) use_output_revision: bool,
    pub(super) active_seconds_delta: u64,
    /// Value forwarded to `resolve_next_action` to build the next state's
    /// `input_json`. When `None`, the task's stored `output_json` is used.
    /// `Choice` states store `{"chosen": target}` as their display output
    /// while forwarding `claimed.task.input_json` to the chosen target.
    pub(super) transition_source: Option<&'a serde_json::Value>,
}

/// Resolves the next DSL action for a transition, fails the claimed task
/// on a permanent transition error, and otherwise commits the completion
/// built from the resolved action. This is the sole production caller of
/// [`resolve_next_action`]; every transition site goes through here so
/// the resolve-or-fail sequence cannot drift between them.
pub(super) async fn advance_claimed(
    deps: &super::WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &factory_dsl::WorkflowDef,
    spec: AdvanceSpec<'_>,
    output_json: serde_json::Value,
    pending_artifacts: Vec<crate::ports::NewArtifact>,
    completion: impl FnOnce(
        crate::ports::NextRunAction,
        serde_json::Value,
        Vec<crate::ports::NewArtifact>,
    ) -> TaskCompletion,
) -> Result<(), StoreError> {
    let transition_source = spec.transition_source.unwrap_or(&output_json).clone();
    let next = match crate::dsl_exec::resolve_next_action(
        workflow,
        deps.artifacts.as_ref(),
        claimed,
        crate::dsl_exec::NextTransitionInput {
            now: spec.now,
            next_target: spec.next_target,
            end: spec.end,
            output_json: transition_source,
            use_output_revision: spec.use_output_revision,
            pending_artifacts: &pending_artifacts,
        },
    )
    .await
    {
        Ok(next) => next,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                &deps.config.commit_retry_policy,
                claimed,
                spec.active_seconds_delta,
                spec.now,
                err.into(),
            )
            .await;
        }
    };
    complete_claimed(
        deps.store.as_ref(),
        &deps.config.commit_retry_policy,
        claimed,
        completion(next, output_json, pending_artifacts),
        spec.now,
    )
    .await
}

#[expect(clippy::too_many_arguments)]
pub(super) async fn fail_claimed(
    store: &dyn RunWorkerStore,
    commit_retry: &RetryPolicy,
    claimed: &ClaimedTask,
    task_status: TaskStatus,
    error_code: TaskErrorCode,
    message: String,
    active_seconds_delta: u64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    fail_claimed_custom(
        store,
        commit_retry,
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
#[expect(clippy::too_many_arguments)]
pub(super) async fn fail_claimed_custom(
    store: &dyn RunWorkerStore,
    commit_retry: &RetryPolicy,
    claimed: &ClaimedTask,
    task_status: TaskStatus,
    error_code: &str,
    message: String,
    active_seconds_delta: u64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let failure = FailTaskTransition {
        fence: claimed_fence(claimed),
        task_status,
        error_code: error_code.to_owned(),
        message: message.into(),
        artifacts: Vec::new(),
        active_seconds_delta,
    };
    retry_transient_commit(commit_retry, "fail_task_fenced", || {
        store.fail_task_fenced(failure.clone(), now)
    })
    .await
    .map_err(Into::into)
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
pub(super) async fn fail_claimed_on_permanent(
    store: &dyn RunWorkerStore,
    commit_retry: &RetryPolicy,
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
        commit_retry,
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
