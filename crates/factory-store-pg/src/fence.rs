//! The lease fence: the single check that a worker still owns a running task.

use factory_core::error::RunStoreError;
use factory_core::ids::{LeaseEpoch, TaskId, WorkerId};
use sqlx::{Postgres, Transaction};

use crate::db::map_sqlx_err;
use crate::mapping::TaskStateInputRow;

/// Locks a running task row only if `lease_owner` and `lease_epoch` still match.
///
/// Every write made on behalf of a lease holder goes through this first, in the
/// same transaction: the row lock keeps the lease from being reclaimed until
/// that transaction ends.
///
/// Returns `RunStoreError::StaleLease` when the task is missing, not running, or fenced.
pub(crate) async fn fence_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: TaskId,
    lease_owner: &WorkerId,
    lease_epoch: LeaseEpoch,
) -> Result<TaskStateInputRow, RunStoreError> {
    sqlx::query_as::<_, TaskStateInputRow>(
        "SELECT run_id, state_name, input_revision_id FROM workflow_tasks \
         WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND lease_epoch = $3 \
         FOR UPDATE",
    )
    .bind(task_id.as_uuid())
    .bind(lease_owner.as_str())
    .bind(lease_epoch.as_i64())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or(RunStoreError::StaleLease {
        task_id,
        expected: lease_epoch,
    })
}

/// For updates to a fenced task's attempt: matching no running attempt means
/// the caller's claim on it is stale too.
pub(crate) fn require_running_attempt(
    rows_affected: u64,
    task_id: TaskId,
    lease_epoch: LeaseEpoch,
) -> Result<(), RunStoreError> {
    if rows_affected == 0 {
        return Err(RunStoreError::StaleLease {
            task_id,
            expected: lease_epoch,
        });
    }
    Ok(())
}
