//! Pre-flight credential/grant resolution and transient failure requeueing.

use std::time::Duration;

use super::repository::resolve_repository_grant;
use super::skills::resolve_and_record_task_skills;
use crate::dsl_exec;
use crate::error::{HarnessError, StoreError};
use crate::model::{
    AttemptErrorKind, ClaimedTask, HarnessCommand, HarnessRequest, TaskAttempt, TaskStatus,
};
use crate::worker::WorkerDeps;
use crate::worker::outcome::{FailureStage, OutcomeContext, TaskFailure, route_task_failure};
use factory_dsl::{TaskErrorCode, TaskState, WorkflowDef};
use tracing::warn;

/// Tenant LLM credential resolution stage: decrypts bound rows into the
/// request and clamps the `OmpYolo` budget to the smallest in-scope
/// remaining spend ceiling (and reserves it for the attempt, issue
/// #524). Returns the launch error, if any; the caller funnels it
/// through the same harness-error path as other pre-flight.
async fn resolve_llm_credential_error(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    attempt: &TaskAttempt,
    req: &mut HarnessRequest,
) -> Result<(), HarnessError> {
    match (&deps.llm, &req.command) {
        (
            Some(llm),
            HarnessCommand::OmpYolo {
                model,
                llm_provider_ref,
                max_cost_usd,
                ..
            },
        ) => {
            let max_cost_usd = *max_cost_usd;
            let (offers, clamp) = crate::worker::llm_credentials::resolve_task_credentials(
                llm,
                attempt.id,
                claimed,
                Some(model),
                llm_provider_ref.as_deref(),
                Some(max_cost_usd),
                deps.clock.now(),
            )
            .await?;
            if llm_provider_ref.is_some() && offers.is_empty() {
                return Err(HarnessError::launch_failed(
                    format!(
                        "pinned llm_provider_ref `{}` could not be resolved to a usable tenant connection; refusing to bill deployment-global env keys",
                        llm_provider_ref.as_deref().unwrap_or_default()
                    ),
                    false,
                ));
            }
            req.llm_credentials = offers;
            if let (Some(clamp), HarnessCommand::OmpYolo { max_cost_usd, .. }) =
                (clamp, &mut req.command)
            {
                *max_cost_usd = (*max_cost_usd).min(clamp);
            }
            Ok(())
        }
        // Only pinned tasks fail closed here: unpinned tasks may
        // legitimately run on explicitly-trusted deployment-global env
        // keys (`FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true`), which is the
        // harness's env-fill path, not a silent fallback.
        (
            None,
            HarnessCommand::OmpYolo {
                llm_provider_ref: Some(_),
                ..
            },
        ) => Err(HarnessError::launch_failed(
            "task pins llm_provider_ref but this worker has no LLM execution deps (no decryption ring / provider store); refusing to bill deployment-global env keys"
                .to_owned(),
            false,
        )),
        _ => Ok(()),
    }
}

/// Runs every pre-flight stage in order, short-circuiting on the first
/// launch error. The caller funnels that error through the same
/// harness-error path as a failed execution, so a started attempt is
/// never abandoned on error.
pub(super) async fn run_preflight(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    attempt: &TaskAttempt,
    req: &mut HarnessRequest,
    step_timeout: Duration,
) -> Result<(), HarnessError> {
    resolve_llm_credential_error(deps, claimed, attempt, req).await?;
    resolve_repository_grant(deps, claimed, req).await?;
    resolve_and_record_task_skills(deps, claimed, attempt, req).await?;
    crate::worker::mcp_credentials::resolve_and_record_task_mcp_servers(
        deps,
        claimed,
        attempt,
        req,
        step_timeout,
    )
    .await
}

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
