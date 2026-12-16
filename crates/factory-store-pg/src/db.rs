use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{IdempotencyKey, RunId, Sha256Hex, TaskId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{Postgres, Row, Transaction};

pub(crate) fn map_sqlx_err(err: sqlx::Error) -> StoreError {
    StoreError::Backend {
        message: format!("postgres error: {err}"),
        source: Some(Box::new(err)),
    }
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
    sqlx::query(
        "INSERT INTO run_events (run_id, task_id, event_type, payload_json, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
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

    let existing = sqlx::query(
        "SELECT request_fingerprint, state, response_json \
         FROM idempotency_keys WHERE scope = $1 AND key = $2",
    )
    .bind(scope)
    .bind(idempotency_key.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let existing_fp: String = existing
        .try_get("request_fingerprint")
        .map_err(map_sqlx_err)?;
    if existing_fp != fingerprint.as_str() {
        return Err(StoreError::IdempotencyConflict {
            scope: scope.to_owned(),
            key: idempotency_key.as_str().to_owned(),
        });
    }

    let state: String = existing.try_get("state").map_err(map_sqlx_err)?;
    let resp: Option<serde_json::Value> = existing.try_get("response_json").map_err(map_sqlx_err)?;
    if state == "completed" {
        if let Some(val) = resp {
            let cached: T = serde_json::from_value(val).map_err(|e| StoreError::Backend {
                message: format!("cached {cached_label} decode failed: {e}"),
                source: Some(Box::new(e)),
            })?;
            return Ok(IdempotencyClaim::Replay(cached));
        }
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
