//! Run cancellation: one transaction fences leases, cancels pending
//! approvals, tasks and running attempts, and marks the run cancelled.
//! Recorded spend is left untouched, so charges already observed still
//! debit the cancelled run (`spend.rs` is deliberately unfenced).

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, RunId};
use factory_core::model::{
    ApprovalStatus, AttemptStatus, IdempotentOutcome, RunEventKind, RunStatus, TaskStatus,
    WorkflowRun,
};
use factory_core::ports::CancelRunOutcome;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::approvals::run_access_for_repository_tx;
use crate::db::{
    fingerprint_json, map_sqlx_err, push_event_tx, run_idempotent_tx, task_status_values,
};
use crate::mapping::RunRow;

/// Idempotency scope for a cancellation. Keyed by tenant, caller and run
/// so two users reusing the same client key on one run do not collide
/// (mirrors the approval-decision scope).
fn cancel_idempotency_scope(auth: &AuthContext, run_id: RunId) -> String {
    format!("cancel_run:{}:{}:{run_id}", auth.tenant_id, auth.user_id)
}

/// Task statuses cancellation closes. `succeeded`/`failed` tasks keep
/// their outcome; everything else can never run again once cancelled.
const CANCELLABLE_TASKS: [TaskStatus; 6] = [
    TaskStatus::Blocked,
    TaskStatus::Ready,
    TaskStatus::Running,
    TaskStatus::WaitingApproval,
    TaskStatus::RetryScheduled,
    TaskStatus::OutcomeUnknown,
];

impl PgStore {
    pub(crate) async fn cancel_run_idempotent_inner(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        now: DateTime<Utc>,
    ) -> Result<CancelRunOutcome, RunStoreError> {
        // A cancel racing a just-inserted task's claim can deadlock;
        // retrying the whole idempotent transaction resolves it.
        crate::retry::retry_on_deadlock(|| async {
            self.cancel_run_idempotent_once(auth, idempotency_key, run_id, now)
                .await
        })
        .await
    }

    async fn cancel_run_idempotent_once(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        now: DateTime<Utc>,
    ) -> Result<CancelRunOutcome, RunStoreError> {
        let scope = cancel_idempotency_scope(auth, run_id);
        let fingerprint = fingerprint_json(&serde_json::json!({
            "tenant_id": auth.tenant_id,
            "user_id": auth.user_id,
            "run_id": run_id,
        }))?;
        let outcome = run_idempotent_tx(
            &self.pool,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "run",
            async |tx| cancel_run_tx(tx, auth, run_id, now).await,
        )
        .await?;
        Ok(match outcome {
            IdempotentOutcome::Created((run, transitioned)) => {
                CancelRunOutcome { run, transitioned }
            }
            // A replay is never a new cancellation.
            IdempotentOutcome::Replayed((run, _)) => CancelRunOutcome {
                run,
                transitioned: false,
            },
        })
    }
}

async fn cancel_run_tx(
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthContext,
    run_id: RunId,
    now: DateTime<Utc>,
) -> Result<(WorkflowRun, bool), RunStoreError> {
    // Canonical lock order (approvals -> tasks -> runs, see `db.rs`):
    // holding the pending approvals and every task row serializes with
    // approval decisions, fenced task transitions and the maintenance
    // sweeps, so a racing completion cannot also finish the run.
    let _pending_approvals: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM approval_requests \
         WHERE run_id = $1 AND status = 'pending' FOR UPDATE",
    )
    .bind(run_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let _task_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM workflow_tasks WHERE run_id = $1 FOR UPDATE")
            .bind(run_id.as_uuid())
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;

    let row = sqlx::query_as::<_, RunRow>("SELECT * FROM workflow_runs WHERE id = $1 FOR UPDATE")
        .bind(run_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::RunNotFound(run_id))?;
    let mut run = row.into_domain()?;
    // Cross-tenant runs are indistinguishable from missing runs.
    if run.tenant_id != auth.tenant_id {
        return Err(RunStoreError::RunNotFound(run_id));
    }
    // A repository's `run_access` gates who may cancel its runs, as it
    // does starting runs and deciding their approval gates.
    if let Some(repository_id) = run.repository_id {
        let access = run_access_for_repository_tx(tx, auth.tenant_id, repository_id).await?;
        if !access.permits(auth) {
            return Err(RunStoreError::Forbidden {
                reason: "you may not cancel runs against this repository".to_owned(),
            });
        }
    }

    match run.status {
        // Already cancelled: cancelling again is a no-op success, with
        // or without the original idempotency key.
        RunStatus::Cancelled => return Ok((run, false)),
        RunStatus::Succeeded | RunStatus::Failed { .. } | RunStatus::TimedOut => {
            return Err(RunStoreError::InvalidTransition {
                reason: format!(
                    "run {run_id} is already {} and cannot be cancelled",
                    run.status.as_db_str()
                ),
            });
        }
        RunStatus::Pending | RunStatus::Running | RunStatus::WaitingApproval { .. } => {}
    }

    apply_cancellation_tx(tx, auth, run_id, now).await?;
    run.status = RunStatus::Cancelled;
    run.updated_at = now;
    Ok((run, true))
}

/// Cancels attempts, tasks and pending approvals of an active run and
/// emits its terminal event. The caller has locked the run's approvals,
/// tasks and run row and checked that the run is still active.
async fn apply_cancellation_tx(
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthContext,
    run_id: RunId,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    // Running attempts end with the run. Unfenced spend recording checks
    // only `cost_usd IS NULL`, so spend observed before or just after
    // cancellation is still retained on these rows. Ends attempts by
    // `run_id` join, not the earlier locked id list, so a task inserted
    // while this transaction waited is covered too.
    sqlx::query(
        "UPDATE task_attempts SET status = $1, finished_at = $2 \
         WHERE status = $3 AND task_id IN \
             (SELECT id FROM workflow_tasks WHERE run_id = $4)",
    )
    .bind(AttemptStatus::Cancelled.as_db_str())
    .bind(now)
    .bind(AttemptStatus::Running.as_db_str())
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    // Fence active leases: clearing the owner and bumping the epoch
    // makes the next `renew_lease` (and every other fenced write from
    // the lease holder) fail with `StaleLease`, whose heartbeater
    // cancels the in-flight harness execution.
    sqlx::query(
        "UPDATE workflow_tasks \
         SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, \
             lease_epoch = lease_epoch + 1, next_run_at = NULL, updated_at = $1 \
         WHERE run_id = $2 AND status = ANY($3)",
    )
    .bind(now)
    .bind(run_id.as_uuid())
    .bind(task_status_values(&CANCELLABLE_TASKS))
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    sqlx::query(
        "UPDATE approval_requests SET status = $1, resolved_at = $2 \
         WHERE run_id = $3 AND status = 'pending'",
    )
    .bind(ApprovalStatus::Cancelled.as_db_str())
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    sqlx::query(
        "UPDATE workflow_runs \
         SET status = 'cancelled', status_detail_json = '{}'::jsonb, updated_at = $1 \
         WHERE id = $2",
    )
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    // The terminal event every other run-ending path emits exactly once;
    // SSE and the web pipeline already render its `cancelled` status.
    push_event_tx(
        tx,
        run_id,
        None,
        RunEventKind::RunCompleted,
        serde_json::json!({ "status": "cancelled", "cancelled_by": auth.login }),
        now,
    )
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::cancel_idempotency_scope;
    use factory_core::identity::AuthContext;
    use factory_core::ids::RunId;

    fn auth(user_id: uuid::Uuid) -> AuthContext {
        AuthContext {
            user_id,
            tenant_id: uuid::Uuid::from_u128(9),
            tenant_slug: "github-user-9".to_owned(),
            role: factory_core::identity::TenantRole::Member,
            login: "alice".to_owned(),
        }
    }

    #[test]
    fn cancel_scope_is_namespaced_per_caller() {
        let run_id = RunId::new();
        let alice = auth(uuid::Uuid::from_u128(1));
        let bob = auth(uuid::Uuid::from_u128(2));
        assert_ne!(
            cancel_idempotency_scope(&alice, run_id),
            cancel_idempotency_scope(&bob, run_id)
        );
        assert_eq!(
            cancel_idempotency_scope(&alice, run_id),
            format!("cancel_run:{}:{}:{run_id}", alice.tenant_id, alice.user_id)
        );
    }
}
