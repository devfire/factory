//! Requeues claims whose pre-flight hit a transient store error.

use crate::dsl_exec;
use crate::error::StoreError;
use crate::model::{AttemptErrorKind, ClaimedTask, TaskStatus};
use crate::worker::WorkerDeps;
use crate::worker::outcome::{FailureStage, OutcomeContext, TaskFailure, route_task_failure};
use factory_dsl::{TaskErrorCode, TaskState, WorkflowDef};
use tracing::warn;

/// Releases the lease by scheduling a retry. Waiting for lease expiry instead
/// would fail a `RequiresReconciliation` run as `OutcomeUnknown` although
/// nothing was executed. Both numbers are 0 when no attempt was recorded.
pub(super) async fn retry_transient_preflight(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &WorkflowDef,
    task_state: &TaskState,
    attempt_number: u32,
    retry_attempt_number: u32,
    err: &impl std::fmt::Display,
) -> Result<(), StoreError> {
    warn!(
        run_id = %claimed.run.id,
        task_id = %claimed.task.id,
        attempt = attempt_number,
        error = %err,
        "transient pre-flight failure"
    );
    let error_code = TaskErrorCode::from(AttemptErrorKind::PrepareFailed);
    let retry_policy = dsl_exec::matching_retry_policy(&task_state.retry, error_code)
        .unwrap_or_else(|| deps.config.retry_policy.clone());
    route_task_failure(
        deps,
        claimed,
        &OutcomeContext {
            workflow,
            task_state,
            attempt_number,
            retry_attempt_number,
            active_delta: 0,
            now: deps.clock.now(),
            effective_command: None,
        },
        TaskFailure {
            stage: FailureStage::PreFlight,
            error_code,
            message: err.to_string().into(),
            logs: Vec::new(),
            retry_policy: Some(retry_policy),
            allow_catch: false,
            terminal_status: TaskStatus::Failed,
            evidence: None,
        },
    )
    .await
}
