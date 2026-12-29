use chrono::{DateTime, Utc};
use factory_core::error::{RunStoreError, SharedStoreError, StoreError};
use factory_core::events::ChangeEvent;
use factory_core::ids::{IdempotencyKey, RunId, Sha256Hex, StateName, TaskId};
use factory_core::intake::WorkItemStatus;
use factory_core::model::{
    IdempotencyPolicy, IdempotentOutcome, RunEventKind, RunStatus, TaskStatus,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::events::PG_EVENTS_CHANNEL;
use crate::mapping::{IdempotencyKeyRow, encode_run_status};

/// Composes a foreign store error into the run area: shared and run variants
/// keep their identity; another area's variants have no run equivalent, so
/// they surface as invalid data carrying the original message.
pub(crate) fn into_run_store_error(err: StoreError) -> RunStoreError {
    match err {
        StoreError::Domain(inner) => RunStoreError::Domain(inner),
        StoreError::Decode {
            entity,
            message,
            source,
        } => RunStoreError::Decode {
            entity,
            message,
            source,
        },
        StoreError::InvalidData { message } => RunStoreError::InvalidData { message },
        StoreError::Backend { message, source } => RunStoreError::Backend { message, source },
        StoreError::Forbidden { reason } => RunStoreError::Forbidden { reason },
        StoreError::IdempotencyConflict { scope, key } => {
            RunStoreError::IdempotencyConflict { scope, key }
        }
        StoreError::IdempotencyInProgress { scope, key } => {
            RunStoreError::IdempotencyInProgress { scope, key }
        }
        StoreError::InvalidTransition { reason } => RunStoreError::InvalidTransition { reason },
        StoreError::BudgetExceeded { reason } => RunStoreError::BudgetExceeded { reason },
        StoreError::StaleLease { task_id, expected } => {
            RunStoreError::StaleLease { task_id, expected }
        }
        StoreError::RunNotFound(inner) => RunStoreError::RunNotFound(inner),
        StoreError::TaskNotFound(inner) => RunStoreError::TaskNotFound(inner),
        StoreError::ApprovalNotFound(inner) => RunStoreError::ApprovalNotFound(inner),
        StoreError::ArtifactNotFound(inner) => RunStoreError::ArtifactNotFound(inner),
        StoreError::WorkflowNotFound(inner) => RunStoreError::WorkflowNotFound(inner),
        StoreError::WorkflowRevisionNotFound {
            workflow_id,
            revision,
        } => RunStoreError::WorkflowRevisionNotFound {
            workflow_id,
            revision,
        },
        StoreError::WorkflowNameConflict { name } => RunStoreError::WorkflowNameConflict { name },
        StoreError::WorkflowRevisionConflict {
            workflow_id,
            expected,
            actual,
        } => RunStoreError::WorkflowRevisionConflict {
            workflow_id,
            expected,
            actual,
        },
        StoreError::WorkflowArchived(inner) => RunStoreError::WorkflowArchived(inner),
        StoreError::RepositoryNotFound(inner) => RunStoreError::RepositoryNotFound(inner),
        StoreError::LlmProviderNotFound(inner) => RunStoreError::LlmProviderNotFound(inner),
        StoreError::LlmProviderConflict { reason } => RunStoreError::LlmProviderConflict { reason },
        StoreError::McpServerNotFound(inner) => RunStoreError::McpServerNotFound(inner),
        StoreError::McpServerNameConflict { name } => RunStoreError::McpServerNameConflict { name },
        StoreError::InvalidMcpServer { reason } => RunStoreError::InvalidMcpServer { reason },
        StoreError::McpServerNotConnected(inner) => RunStoreError::McpServerNotConnected(inner),
        StoreError::McpServerConfigChanged(inner) => RunStoreError::McpServerConfigChanged(inner),
        StoreError::McpServerNotBound(inner) => RunStoreError::McpServerNotBound(inner),
        StoreError::McpToolOutsideBindingCeiling { tool } => {
            RunStoreError::McpToolOutsideBindingCeiling { tool }
        }
        StoreError::SkillNotFound(inner) => RunStoreError::SkillNotFound(inner),
        StoreError::SkillNameConflict { name } => RunStoreError::SkillNameConflict { name },
        StoreError::InvalidSkill { reason } => RunStoreError::InvalidSkill { reason },
        StoreError::InvalidRepositoryRequest { reason } => {
            RunStoreError::InvalidRepositoryRequest { reason }
        }
        StoreError::WorkflowNameMismatch {
            workflow_id,
            expected,
            actual,
        } => RunStoreError::WorkflowNameMismatch {
            workflow_id,
            expected,
            actual,
        },
        other @ (StoreError::TenantNotFound(_)
        | StoreError::IdentityNotFound(_)
        | StoreError::IdentityConflict { .. }
        | StoreError::ForgeConnectionNotFound(_)
        | StoreError::RepositoryConflict { .. }
        | StoreError::WorkItemNotFound(_)
        | StoreError::WorkItemConflict { .. }
        | StoreError::IntakeRuleNotFound(_)
        | StoreError::IntakeRuleConflict { .. }
        | StoreError::ScheduleNotFound(_)
        | StoreError::ScheduleConflict { .. }
        | StoreError::InvalidIntakeRequest { .. }) => RunStoreError::InvalidData {
            message: other.to_string(),
        },
    }
}

pub(crate) fn map_sqlx_err(err: sqlx::Error) -> SharedStoreError {
    if matches!(
        err,
        sqlx::Error::ColumnNotFound(_)
            | sqlx::Error::ColumnDecode { .. }
            | sqlx::Error::ColumnIndexOutOfBounds { .. }
            | sqlx::Error::Decode(_)
    ) {
        SharedStoreError::Decode {
            entity: "pg_row",
            message: err.to_string(),
            source: Some(Box::new(err)),
        }
    } else if sqlstate(&err).is_some_and(|code| is_data_exception_sqlstate(&code)) {
        SharedStoreError::InvalidData {
            message: format!("postgres error: {err}"),
        }
    } else {
        SharedStoreError::Backend {
            message: format!("postgres error: {err}"),
            source: Some(Box::new(err)),
        }
    }
}

/// Single definition of the JSON-encoding helper shared by intake and
/// repository persistence.
pub(crate) fn encode_json<T: Serialize>(value: &T) -> Result<serde_json::Value, SharedStoreError> {
    serde_json::to_value(value).map_err(|e| SharedStoreError::Backend {
        message: format!("serialize failed: {e}"),
        source: Some(Box::new(e)),
    })
}

/// True for a unique violation; `constraint` narrows it to one named constraint
/// or unique index, `None` accepts any.
pub(crate) fn is_unique_violation(err: &sqlx::Error, constraint: Option<&str>) -> bool {
    err.as_database_error().is_some_and(|db_err| {
        db_err.code().as_deref() == Some("23505")
            && constraint.is_none_or(|name| db_err.constraint() == Some(name))
    })
}

/// Decodes a stored JSON column, naming the entity and column on failure.
pub(crate) fn decode_json<T: DeserializeOwned>(
    value: serde_json::Value,
    entity: &'static str,
    column: &str,
) -> Result<T, SharedStoreError> {
    serde_json::from_value(value).map_err(|e| SharedStoreError::Decode {
        entity,
        message: format!("invalid {column}: {e}"),
        source: Some(Box::new(e)),
    })
}

/// DB strings for the active run-status list, for `status = ANY($n)` binds.
pub(crate) fn run_status_values() -> Vec<String> {
    RunStatus::ACTIVE_DB_STR
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// DB strings for the open task-status list, for `status = ANY($n)` binds.
pub(crate) fn task_status_values(statuses: &[TaskStatus]) -> Vec<String> {
    statuses.iter().map(|s| s.as_db_str().to_owned()).collect()
}

/// DB strings for a closed work-item status list, for `status = ANY($n)` binds.
pub(crate) fn work_item_status_values(statuses: &[WorkItemStatus]) -> Vec<String> {
    statuses.iter().map(|s| s.as_str().to_owned()).collect()
}

/// Literal SQL list for the one site that cannot take a bound parameter: the
/// `ON CONFLICT` partial-index inference predicate must match the index
/// predicate, which Postgres compares without parameter substitution.
pub(crate) fn work_item_status_list_sql(statuses: &[WorkItemStatus]) -> String {
    let mut out = String::from("(");
    for (i, status) in statuses.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push('\'');
        out.push_str(status.as_str());
        out.push('\'');
    }
    out.push(')');
    out
}

/// SQLSTATE class 22 (`data_exception`), e.g. a NUL in `jsonb`.
fn is_data_exception_sqlstate(code: &str) -> bool {
    code.starts_with("22")
}

pub(crate) fn sqlstate(err: &sqlx::Error) -> Option<std::borrow::Cow<'_, str>> {
    err.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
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
) -> Result<DateTime<Utc>, SharedStoreError> {
    let secs = i64::try_from(ttl.as_secs()).map_err(|_| SharedStoreError::InvalidTransition {
        reason: format!("{what} duration out of range: {ttl:?}"),
    })?;
    let ttl = chrono::Duration::try_seconds(secs)
        .and_then(|d| {
            // Sub-second nanos are < 1s, so `nanoseconds` cannot overflow.
            let subsec = chrono::Duration::nanoseconds(i64::from(ttl.subsec_nanos()));
            d.checked_add(&subsec)
        })
        .ok_or_else(|| SharedStoreError::InvalidTransition {
            reason: format!("{what} duration out of range: {ttl:?}"),
        })?;
    now.checked_add_signed(ttl)
        .ok_or_else(|| SharedStoreError::InvalidTransition {
            reason: format!("{what} deadline out of range"),
        })
}

/// The delay of a "next due" query: milliseconds from now, negative when
/// overdue, `NULL` when nothing is scheduled.
pub(crate) fn due_in(millis: Option<i64>) -> Option<std::time::Duration> {
    millis.map(|ms| std::time::Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
}

/// `ttl` for `NOW() + $n * INTERVAL '1 microsecond'`. Lease expiry is written
/// and judged on the database clock only.
pub(crate) fn lease_ttl_micros(ttl: std::time::Duration) -> Result<i64, SharedStoreError> {
    i64::try_from(ttl.as_micros()).map_err(|_| SharedStoreError::InvalidTransition {
        reason: format!("lease duration out of range: {ttl:?}"),
    })
}

pub(crate) fn fingerprint_json<T: Serialize>(value: &T) -> Result<Sha256Hex, SharedStoreError> {
    let bytes = serde_json::to_vec(value).map_err(|e| SharedStoreError::Backend {
        message: format!("fingerprint serialization failed: {e}"),
        source: Some(Box::new(e)),
    })?;
    Ok(Sha256Hex::digest_bytes(&bytes))
}

/// Emits a transactional `pg_notify` on [`PG_EVENTS_CHANNEL`].
///
/// PostgreSQL queues the notification in the active transaction and delivers
/// it to listeners only if the transaction commits.
pub(crate) async fn notify_change_tx(
    tx: &mut Transaction<'_, Postgres>,
    event: &ChangeEvent,
) -> Result<(), SharedStoreError> {
    let payload = serde_json::to_string(event).map_err(|e| SharedStoreError::Backend {
        message: format!("change event serialization failed: {e}"),
        source: Some(Box::new(e)),
    })?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PG_EVENTS_CHANNEL)
        .bind(payload)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    Ok(())
}

pub(crate) async fn push_event_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: Option<TaskId>,
    event_type: RunEventKind,
    payload_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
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
    let (seq, tenant_id): (i64, Uuid) = sqlx::query_as(
        "UPDATE workflow_runs SET next_event_seq = next_event_seq + 1 \
         WHERE id = $1 RETURNING next_event_seq - 1, tenant_id",
    )
    .bind(run_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or(RunStoreError::RunNotFound(run_id))?;

    sqlx::query(
        "INSERT INTO run_events (seq, run_id, task_id, event_type, payload_json, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(seq)
    .bind(run_id.as_uuid())
    .bind(task_id.map(|t| t.as_uuid()))
    .bind(event_type.as_str())
    .bind(payload_json)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    notify_change_tx(
        tx,
        &ChangeEvent::Run {
            tenant_id,
            run_id,
            seq,
        },
    )
    .await?;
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
) -> Result<IdempotencyClaim<T>, SharedStoreError> {
    // Insert, then resolve the existing row. `prune_idempotency_keys`
    // may delete an expired row between the conflicting insert and the
    // SELECT, so `fetch_optional` + one insert retry: a `None` is a
    // lost race with the pruner, not a `RowNotFound` 500.
    let mut attempt = 0u8;
    let existing = loop {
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

        let row = sqlx::query_as::<_, IdempotencyKeyRow>(
            "SELECT request_fingerprint, state, response_json \
             FROM idempotency_keys WHERE scope = $1 AND key = $2",
        )
        .bind(scope)
        .bind(idempotency_key.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        if let Some(existing) = row {
            break existing;
        }
        // Pruned between insert and select: retry the insert once.
        // A second miss means another claimant owns the key.
        attempt += 1;
        if attempt > 1 {
            return Err(SharedStoreError::IdempotencyInProgress {
                scope: scope.to_owned(),
                key: idempotency_key.as_str().to_owned(),
            });
        }
    };

    if existing.request_fingerprint != fingerprint.as_str() {
        return Err(SharedStoreError::IdempotencyConflict {
            scope: scope.to_owned(),
            key: idempotency_key.as_str().to_owned(),
        });
    }

    if existing.state == "completed"
        && let Some(val) = existing.response_json
    {
        let cached: T = serde_json::from_value(val).map_err(|e| SharedStoreError::Decode {
            entity: "idempotency_key",
            message: format!("cached {cached_label} decode failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        return Ok(IdempotencyClaim::Replay(cached));
    }

    Err(SharedStoreError::IdempotencyInProgress {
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
) -> Result<(), SharedStoreError> {
    let response_json = serde_json::to_value(response).map_err(|e| SharedStoreError::Backend {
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
) -> Result<(), SharedStoreError> {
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

/// Sets the status of a run that is still active.
///
/// Terminal statuses are final: returns `false` and changes nothing when the
/// run already has one.
pub(crate) async fn set_run_status_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    status: &RunStatus,
    now: DateTime<Utc>,
) -> Result<bool, SharedStoreError> {
    let (status_str, detail_json) = encode_run_status(status);
    let res = sqlx::query(
        "UPDATE workflow_runs \
         SET status = $1, status_detail_json = $2, updated_at = $3 \
         WHERE id = $4 AND status = ANY($5)",
    )
    .bind(status_str)
    .bind(detail_json)
    .bind(now)
    .bind(run_id.as_uuid())
    .bind(run_status_values())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(res.rows_affected() > 0)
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
) -> Result<u64, SharedStoreError> {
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
) -> Result<IdempotentOutcome<T>, RunStoreError>
where
    T: Serialize + DeserializeOwned,
    F: AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, RunStoreError>,
{
    let mut tx = pool.begin().await.map_err(map_sqlx_err)?;
    if let IdempotencyClaim::Replay(cached) =
        claim_idempotency_tx::<T>(&mut tx, scope, idempotency_key, fingerprint, now, label).await?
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
    fn checked_deadline_preserves_subsecond_and_rejects_overflow() {
        use std::time::Duration;
        let now = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 1, 1, 0, 0, 0).unwrap();
        let deadline = checked_deadline(now, Duration::from_millis(500), "lease").unwrap();
        assert_eq!(deadline, now + chrono::Duration::milliseconds(500));
        assert!(matches!(
            checked_deadline(now, Duration::from_secs(u64::MAX), "lease"),
            Err(SharedStoreError::InvalidTransition { .. })
        ));
    }
}
