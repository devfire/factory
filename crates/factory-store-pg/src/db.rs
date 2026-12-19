use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{IdempotencyKey, LeaseEpoch, RunId, Sha256Hex, StateName, TaskId, WorkerId};
use factory_core::model::{IdempotencyPolicy, IdempotentOutcome, RunStatus, TaskStatus};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::mapping::{IdempotencyKeyRow, TaskStateInputRow, encode_run_status};

pub(crate) fn map_sqlx_err(err: sqlx::Error) -> StoreError {
    if matches!(
        err,
        sqlx::Error::ColumnNotFound(_)
            | sqlx::Error::ColumnDecode { .. }
            | sqlx::Error::ColumnIndexOutOfBounds { .. }
            | sqlx::Error::Decode(_)
    ) {
        StoreError::Decode {
            entity: "pg_row",
            message: err.to_string(),
            source: Some(Box::new(err)),
        }
    } else {
        StoreError::Backend {
            message: format!("postgres error: {err}"),
            source: Some(Box::new(err)),
        }
    }
}

/// Postgres SQLSTATE for `unique_violation`.
pub(crate) const PG_UNIQUE_VIOLATION: &str = "23505";

/// True when `err` is a Postgres unique-violation (`SQLSTATE 23505`).
pub(crate) fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|db_err| db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION))
}

/// SQLSTATEs where retrying the transaction can succeed (deadlock / serialization failure).
pub(crate) fn is_retryable_sqlstate(code: &str) -> bool {
    matches!(code, "40P01" | "40001")
}

fn is_retryable_sqlx_err(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| is_retryable_sqlstate(code.as_ref()))
}

/// True when `err` is a deadlock/serialization failure that a transaction
/// retry can resolve; other backend errors must not be retried blindly.
pub(crate) fn is_retryable_store_error(err: &StoreError) -> bool {
    match err {
        StoreError::Backend { source, .. } => source
            .as_deref()
            .and_then(|e| e.downcast_ref::<sqlx::Error>())
            .is_some_and(is_retryable_sqlx_err),
        StoreError::RunNotFound(_)
        | StoreError::TaskNotFound(_)
        | StoreError::ApprovalNotFound(_)
        | StoreError::ArtifactNotFound(_)
        | StoreError::WorkflowNotFound(_)
        | StoreError::WorkflowRevisionNotFound { .. }
        | StoreError::WorkflowNameConflict { .. }
        | StoreError::WorkflowRevisionConflict { .. }
        | StoreError::WorkflowArchived(_)
        | StoreError::WorkflowNameMismatch { .. }
        | StoreError::StaleLease { .. }
        | StoreError::IdempotencyConflict { .. }
        | StoreError::IdempotencyInProgress { .. }
        | StoreError::InvalidTransition { .. }
        | StoreError::BudgetExceeded { .. }
        | StoreError::Domain(_)
        | StoreError::Decode { .. } | _ => false,
    }
}

/// `now + ttl` without silent truncation or overflow: sub-second TTLs are
/// preserved (not truncated to whole seconds) and a TTL that cannot be
/// represented as a chrono duration, or that overflows the deadline, is
/// an error instead of a panic (`ChronoDuration::seconds`) or a silently
/// substituted default.
pub(crate) fn checked_deadline(
    now: DateTime<Utc>,
    ttl: std::time::Duration,
    what: &str,
) -> Result<DateTime<Utc>, StoreError> {
    let secs = i64::try_from(ttl.as_secs()).map_err(|_| StoreError::InvalidTransition {
        reason: format!("{what} duration out of range: {ttl:?}"),
    })?;
    let ttl = chrono::Duration::try_seconds(secs)
        .and_then(|d| {
            // Sub-second nanos are < 1s, so `nanoseconds` cannot overflow.
            let subsec = chrono::Duration::nanoseconds(i64::from(ttl.subsec_nanos()));
            d.checked_add(&subsec)
        })
        .ok_or_else(|| StoreError::InvalidTransition {
            reason: format!("{what} duration out of range: {ttl:?}"),
        })?;
    now.checked_add_signed(ttl)
        .ok_or_else(|| StoreError::InvalidTransition {
            reason: format!("{what} deadline out of range"),
        })
}

pub(crate) fn fingerprint_json<T: Serialize>(value: &T) -> Result<Sha256Hex, StoreError> {
    let bytes = serde_json::to_vec(value).map_err(|e| StoreError::Backend {
        message: format!("fingerprint serialization failed: {e}"),
        source: Some(Box::new(e)),
    })?;
    Ok(Sha256Hex::digest_bytes(&bytes))
}

pub(crate) async fn push_event_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: Option<TaskId>,
    event_type: &str,
    payload_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    // Allocate seq from the per-run counter while holding the
    // workflow_runs row lock. This is the ONLY way events are inserted, so
    // per-run seq order always matches commit order: a concurrent writer for
    // the same run blocks here until this transaction commits or rolls back,
    // and a rolled-back allocation is reverted with the counter (no gap).
    // after_seq consumers therefore can never advance past an event that
    // is still uncommitted (the old global BIGSERIAL allowed exactly that).
    // Callers must acquire this lock last (canonical order: approvals ->
    // tasks -> runs); transactions that already updated workflow_runs
    // hold the lock and re-enter it for free.
    let seq: i64 = sqlx::query_scalar(
        "UPDATE workflow_runs SET next_event_seq = next_event_seq + 1 \
         WHERE id = $1 RETURNING next_event_seq - 1",
    )
    .bind(run_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or(StoreError::RunNotFound(run_id))?;

    sqlx::query(
        "INSERT INTO run_events (seq, run_id, task_id, event_type, payload_json, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(seq)
    .bind(run_id.as_uuid())
    .bind(task_id.map(|t| t.as_uuid()))
    .bind(event_type)
    .bind(payload_json)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

pub(crate) enum IdempotencyClaim<T> {
    /// This transaction owns the new in-progress idempotency claim.
    Claimed,
    /// A previous completed request with the same key and fingerprint produced `T`.
    Replay(T),
}

/// Atomically claims `(scope, idempotency_key)` inside `tx`, or resolves an existing entry.
///
/// On `Replay` or `Err`, the caller should roll back `tx` (or let it drop).
pub(crate) async fn claim_idempotency_tx<T: DeserializeOwned>(
    tx: &mut Transaction<'_, Postgres>,
    scope: &str,
    idempotency_key: &IdempotencyKey,
    fingerprint: &Sha256Hex,
    now: DateTime<Utc>,
    cached_label: &str,
) -> Result<IdempotencyClaim<T>, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO idempotency_keys (scope, key, request_fingerprint, state, created_at) \
         VALUES ($1, $2, $3, 'in_progress', $4) \
         ON CONFLICT (scope, key) DO NOTHING",
    )
    .bind(scope)
    .bind(idempotency_key.as_str())
    .bind(fingerprint.as_str())
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    if inserted.rows_affected() > 0 {
        return Ok(IdempotencyClaim::Claimed);
    }

    let existing = sqlx::query_as::<_, IdempotencyKeyRow>(
        "SELECT request_fingerprint, state, response_json \
         FROM idempotency_keys WHERE scope = $1 AND key = $2",
    )
    .bind(scope)
    .bind(idempotency_key.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    if existing.request_fingerprint != fingerprint.as_str() {
        return Err(StoreError::IdempotencyConflict {
            scope: scope.to_owned(),
            key: idempotency_key.as_str().to_owned(),
        });
    }

    if existing.state == "completed"
        && let Some(val) = existing.response_json
    {
        let cached: T = serde_json::from_value(val).map_err(|e| StoreError::Decode {
            entity: "idempotency_key",
            message: format!("cached {cached_label} decode failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        return Ok(IdempotencyClaim::Replay(cached));
    }

    Err(StoreError::IdempotencyInProgress {
        scope: scope.to_owned(),
        key: idempotency_key.as_str().to_owned(),
    })
}

pub(crate) async fn complete_idempotency_tx<T: Serialize>(
    tx: &mut Transaction<'_, Postgres>,
    scope: &str,
    idempotency_key: &IdempotencyKey,
    response: &T,
    label: &str,
) -> Result<(), StoreError> {
    let response_json = serde_json::to_value(response).map_err(|e| StoreError::Backend {
        message: format!("{label} serialize failed: {e}"),
        source: Some(Box::new(e)),
    })?;
    sqlx::query(
        "UPDATE idempotency_keys SET state = 'completed', response_json = $1 \
         WHERE scope = $2 AND key = $3",
    )
    .bind(response_json)
    .bind(scope)
    .bind(idempotency_key.as_str())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

/// Locks a running task row only if `lease_owner` and `lease_epoch` still match.
///
/// Returns `StoreError::StaleLease` when the task is missing, not running, or fenced.
pub(crate) async fn lock_fenced_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: TaskId,
    lease_owner: &WorkerId,
    lease_epoch: LeaseEpoch,
) -> Result<TaskStateInputRow, StoreError> {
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
    .ok_or(StoreError::StaleLease {
        task_id,
        expected: lease_epoch,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_workflow_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: TaskId,
    run_id: RunId,
    state_name: &StateName,
    visit_index: i32,
    status: TaskStatus,
    policy: IdempotencyPolicy,
    input_revision_id: Option<Uuid>,
    input_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO workflow_tasks ( \
            id, run_id, state_name, visit_index, status, idempotency_policy, \
            input_revision_id, input_json, lease_epoch, created_at, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9, $9)",
    )
    .bind(task_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(state_name.as_str())
    .bind(visit_index)
    .bind(status.as_db_str())
    .bind(policy.as_db_str())
    .bind(input_revision_id)
    .bind(input_json)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

pub(crate) async fn set_run_status_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    status: &RunStatus,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let (status_str, detail_json) = encode_run_status(status);
    sqlx::query(
        "UPDATE workflow_runs \
         SET status = $1, status_detail_json = $2, updated_at = $3 \
         WHERE id = $4",
    )
    .bind(status_str)
    .bind(detail_json)
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

/// Deletes up to `limit` (clamped to `1..=500`) expired rows from `table` keyed by `pk_col`.
///
/// `table` and `pk_col` must be static SQL identifiers (never caller-supplied).
pub(crate) async fn purge_expired_rows(
    pool: &PgPool,
    table: &'static str,
    pk_col: &'static str,
    now: DateTime<Utc>,
    limit: u32,
) -> Result<u64, StoreError> {
    let bounded = i64::from(limit.clamp(1, 500));
    let sql = format!(
        "DELETE FROM {table} WHERE {pk_col} IN ( \
             SELECT {pk_col} FROM {table} \
             WHERE expires_at <= $1 ORDER BY expires_at ASC LIMIT $2 \
         )"
    );
    let res = sqlx::query(&sql)
        .bind(now)
        .bind(bounded)
        .execute(pool)
        .await
        .map_err(map_sqlx_err)?;
    Ok(res.rows_affected())
}

pub(crate) async fn run_idempotent_tx<T, F>(
    pool: &PgPool,
    scope: &str,
    idempotency_key: &IdempotencyKey,
    fingerprint: &Sha256Hex,
    now: DateTime<Utc>,
    label: &str,
    op: F,
) -> Result<IdempotentOutcome<T>, StoreError>
where
    T: Serialize + DeserializeOwned,
    F: AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, StoreError>,
{
    let mut tx = pool.begin().await.map_err(map_sqlx_err)?;
    if let IdempotencyClaim::Replay(cached) = claim_idempotency_tx::<T>(
        &mut tx,
        scope,
        idempotency_key,
        fingerprint,
        now,
        label,
    )
    .await?
    {
        tx.rollback().await.map_err(map_sqlx_err)?;
        return Ok(IdempotentOutcome::Replayed(cached));
    }

    let result = op(&mut tx).await?;
    complete_idempotency_tx(&mut tx, scope, idempotency_key, &result, label).await?;
    tx.commit().await.map_err(map_sqlx_err)?;
    Ok(IdempotentOutcome::Created(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_unique_violation_matches_structured_sqlstate_only() {
        use std::borrow::Cow;
        use std::fmt;

        #[derive(Debug)]
        struct FakeDbErr {
            code: Option<&'static str>,
            msg: &'static str,
        }
        impl fmt::Display for FakeDbErr {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.msg)
            }
        }
        impl std::error::Error for FakeDbErr {}
        impl sqlx::error::DatabaseError for FakeDbErr {
            fn message(&self) -> &str {
                self.msg
            }
            fn code(&self) -> Option<Cow<'_, str>> {
                self.code.map(Cow::Borrowed)
            }
            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }
            fn kind(&self) -> sqlx::error::ErrorKind {
                sqlx::error::ErrorKind::Other
            }
        }

        let unique = sqlx::Error::Database(Box::new(FakeDbErr {
            code: Some(PG_UNIQUE_VIOLATION),
            msg: "duplicate key value",
        }));
        assert!(is_unique_violation(&unique));

        let other_code_with_23505_in_msg = sqlx::Error::Database(Box::new(FakeDbErr {
            code: Some("23503"),
            msg: "unique constraint 23505 mentioned in text",
        }));
        assert!(!is_unique_violation(&other_code_with_23505_in_msg));

        let non_db = sqlx::Error::Protocol("unique 23505".into());
        assert!(!is_unique_violation(&non_db));
    }

    #[test]
    fn only_deadlock_and_serialization_sqlstates_are_retryable() {
        assert!(is_retryable_sqlstate("40P01"));
        assert!(is_retryable_sqlstate("40001"));
        assert!(!is_retryable_sqlstate("23505"));
        assert!(!is_retryable_sqlstate("57P01"));
    }

    #[test]
    fn checked_deadline_preserves_subsecond_and_rejects_overflow() {
        use std::time::Duration;
        let now = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 1, 1, 0, 0, 0).unwrap();
        let deadline = checked_deadline(now, Duration::from_millis(500), "lease").unwrap();
        assert_eq!(deadline, now + chrono::Duration::milliseconds(500));
        assert!(matches!(
            checked_deadline(now, Duration::from_secs(u64::MAX), "lease"),
            Err(StoreError::InvalidTransition { .. })
        ));
    }
}
