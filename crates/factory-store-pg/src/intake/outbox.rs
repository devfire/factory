//! PostgreSQL implementation of [`StatusOutboxStore`] with generation fencing,
//! per-claim `claim_token`, and database-clock (`NOW()`) lease expiry.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{IntakeStoreError, SharedStoreError};
use factory_core::ids::WorkItemId;
use factory_core::intake::{ClaimedOutboxItem, StatusOutboxStore};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{lease_ttl_micros, map_sqlx_err};

/// Queues one coalesced status-outbox row for a GitHub-issue work item
/// inside the caller's transaction, and is a no-op otherwise.
///
/// The single definition of the "if the item is a GitHub issue" guard that
/// preceded every [`upsert_outbox_tx`] call site (#283): a status change
/// that forgot the guard never reached GitHub.
pub(crate) async fn sync_outbox_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    work_item_id: WorkItemId,
    source_kind: &factory_core::intake::WorkSourceKind,
    external_issue_number: Option<u64>,
) -> Result<(), SharedStoreError> {
    if *source_kind == factory_core::intake::WorkSourceKind::GithubIssue
        && external_issue_number.is_some()
    {
        upsert_outbox_tx(tx, tenant_id, work_item_id).await?;
    }
    Ok(())
}

/// Upserts the single coalesced outbox row for a GitHub-issue work item inside
/// the caller's transaction, bumping `generation` without touching any active
/// `lease_expires_at` or `claim_token`.
pub(crate) async fn upsert_outbox_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    work_item_id: WorkItemId,
) -> Result<(), SharedStoreError> {
    sqlx::query(
        "INSERT INTO intake_status_outbox ( \
            work_item_id, tenant_id, generation, claim_token, status, \
            attempts, next_attempt_at, lease_expires_at, last_error, updated_at \
         ) VALUES ($1, $2, 1, NULL, 'pending', 0, NOW(), NULL, NULL, NOW()) \
         ON CONFLICT (work_item_id) DO UPDATE SET \
            generation = intake_status_outbox.generation + 1, \
            status = 'pending', \
            attempts = 0, \
            next_attempt_at = LEAST(intake_status_outbox.next_attempt_at, NOW()), \
            updated_at = NOW()",
    )
    .bind(work_item_id.as_uuid())
    .bind(tenant_id)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

#[derive(FromRow)]
struct OutboxClaimRow {
    work_item_id: Uuid,
    tenant_id: Uuid,
    generation: i64,
    claim_token: Uuid,
    attempts: i32,
}

#[async_trait]
impl StatusOutboxStore for PgStore {
    async fn next_outbox_due(&self) -> Result<Option<Duration>, IntakeStoreError> {
        let millis: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM \
                 MIN(GREATEST(next_attempt_at, lease_expires_at)) - NOW()) * 1000)::BIGINT \
             FROM intake_status_outbox WHERE status = 'pending'",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(crate::db::due_in(millis))
    }

    async fn claim_due_outbox(
        &self,
        lease_ttl: Duration,
        limit: u32,
    ) -> Result<Vec<ClaimedOutboxItem>, IntakeStoreError> {
        let ttl_micros = lease_ttl_micros(lease_ttl)?;
        let limit = i64::from(limit.clamp(1, 200));
        let rows = sqlx::query_as::<_, OutboxClaimRow>(
            "UPDATE intake_status_outbox \
             SET lease_expires_at = NOW() + $1 * INTERVAL '1 microsecond', \
                 claim_token = gen_random_uuid(), \
                 attempts = attempts + 1, \
                 updated_at = NOW() \
             WHERE work_item_id IN ( \
                 SELECT work_item_id FROM intake_status_outbox \
                 WHERE status = 'pending' \
                   AND next_attempt_at <= NOW() \
                   AND (lease_expires_at IS NULL OR lease_expires_at <= NOW()) \
                 ORDER BY next_attempt_at ASC \
                 FOR UPDATE SKIP LOCKED \
                 LIMIT $2 \
             ) \
             RETURNING work_item_id, tenant_id, generation, claim_token, attempts",
        )
        .bind(ttl_micros)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        rows.into_iter()
            .map(|r| {
                Ok(ClaimedOutboxItem {
                    work_item_id: WorkItemId::from_uuid(r.work_item_id),
                    tenant_id: r.tenant_id,
                    generation: r.generation,
                    claim_token: r.claim_token,
                    attempts: u32::try_from(r.attempts).map_err(|_| SharedStoreError::Decode {
                        entity: "intake_status_outbox",
                        message: format!("negative attempts: {}", r.attempts),
                        source: None,
                    })?,
                })
            })
            .collect()
    }

    async fn mark_delivered(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        status_comment_id: Option<i64>,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Lock `work_items` before `intake_status_outbox`: every other
        // writer (run transitions via the sync trigger, dispatch, cancel,
        // retry, archiving) takes the work item first, so taking the outbox
        // first here would invert the order and deadlock with them (#316).
        // `FOR NO KEY UPDATE` matches those writers' row locks, and the
        // current `status_comment_id` lets us skip the write below when the
        // id is unchanged.
        let current_comment_id: Option<Option<i64>> = sqlx::query_scalar(
            "SELECT status_comment_id FROM work_items WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(work_item_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        // Only the holder of `claim_token` may release the lease. If a newer
        // generation arrived during the outbound call, keep status = 'pending'
        // and reset next_attempt_at = NOW() for immediate re-delivery.
        let released = sqlx::query(
            "UPDATE intake_status_outbox \
             SET status = CASE WHEN generation = $3 THEN 'delivered' ELSE 'pending' END, \
                 next_attempt_at = CASE WHEN generation = $3 THEN next_attempt_at ELSE NOW() END, \
                 lease_expires_at = NULL, \
                 claim_token = NULL, \
                 last_error = NULL, \
                 updated_at = NOW() \
             WHERE work_item_id = $1 AND claim_token = $2",
        )
        .bind(work_item_id.as_uuid())
        .bind(claim_token)
        .bind(claimed_generation)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        // Persist status_comment_id (even if generation advanced, so the
        // next delivery updates the same bot comment in place) only when
        // this call still held the lease: a reporter whose claim expired
        // and was re-claimed must not overwrite the current holder's id.
        if released.rows_affected() == 1
            && let Some(comment_id) = status_comment_id
            && current_comment_id != Some(Some(comment_id))
        {
            sqlx::query(
                "UPDATE work_items SET status_comment_id = $1, updated_at = $2 \
                 WHERE id = $3",
            )
            .bind(comment_id)
            .bind(now)
            .bind(work_item_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        tx.commit()
            .await
            .map_err(|e| IntakeStoreError::from(map_sqlx_err(e)))
    }

    async fn reschedule_retry(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        next_attempt_at: DateTime<Utc>,
        error: &str,
        _now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        sqlx::query(
            "UPDATE intake_status_outbox \
             SET status = 'pending', \
                 next_attempt_at = CASE WHEN generation = $3 THEN $4 ELSE NOW() END, \
                 lease_expires_at = NULL, \
                 claim_token = NULL, \
                 last_error = $5, \
                 updated_at = NOW() \
             WHERE work_item_id = $1 AND claim_token = $2",
        )
        .bind(work_item_id.as_uuid())
        .bind(claim_token)
        .bind(claimed_generation)
        .bind(next_attempt_at)
        .bind(error)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn mark_dead_letter(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        error: &str,
        _now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        sqlx::query(
            "UPDATE intake_status_outbox \
             SET status = CASE WHEN generation = $3 THEN 'dead_letter' ELSE 'pending' END, \
                 next_attempt_at = CASE WHEN generation = $3 THEN next_attempt_at ELSE NOW() END, \
                 lease_expires_at = NULL, \
                 claim_token = NULL, \
                 last_error = $4, \
                 updated_at = NOW() \
             WHERE work_item_id = $1 AND claim_token = $2",
        )
        .bind(work_item_id.as_uuid())
        .bind(claim_token)
        .bind(claimed_generation)
        .bind(error)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }
}
