//! Spend-ceiling reservation and settlement for LLM provider connections.

use chrono::{DateTime, Utc};
use factory_core::error::LlmProviderStoreError;
use factory_core::ids::AttemptId;
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;

impl PgStore {
    pub(super) async fn reserve_spend_inner(
        &self,
        attempt_id: AttemptId,
        connection_id: Uuid,
        amount_micros: i64,
        now: DateTime<Utc>,
    ) -> Result<i64, LlmProviderStoreError> {
        if amount_micros <= 0 {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Lock the connection row: concurrent reservations serialize
        // here and each observes the reservations committed before it.
        let row: Option<(Option<i64>, i64)> = sqlx::query_as(
            "SELECT spend_ceiling_micros_usd, spent_micros_usd FROM llm_providers \
             WHERE id = $1 FOR UPDATE",
        )
        .bind(connection_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some((ceiling, spent)) = row else {
            return Err(LlmProviderStoreError::LlmProviderNotFound(connection_id));
        };
        // Idempotent per (attempt, connection): a second reservation for
        // the same pair returns the already-reserved amount (checked
        // under the row lock so a concurrent duplicate cannot slip
        // between the check and the insert).
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT reserved_micros_usd FROM llm_spend_reservations \
             WHERE attempt_id = $1 AND connection_id = $2 AND settled_at IS NULL",
        )
        .bind(attempt_id.as_uuid())
        .bind(connection_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if let Some(reserved) = existing {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(reserved);
        }
        let Some(ceiling) = ceiling else {
            // No ceiling: nothing to protect, no row to count against.
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(amount_micros);
        };
        let active_reserved: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(reserved_micros_usd), 0) FROM llm_spend_reservations \
             WHERE connection_id = $1 AND settled_at IS NULL",
        )
        .bind(connection_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let remaining = ceiling
            .saturating_sub(spent)
            .saturating_sub(active_reserved)
            .max(0);
        let reserved = amount_micros.min(remaining);
        if reserved > 0 {
            sqlx::query(
                "INSERT INTO llm_spend_reservations \
                 (attempt_id, connection_id, reserved_micros_usd, created_at) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (attempt_id, connection_id) DO NOTHING",
            )
            .bind(attempt_id.as_uuid())
            .bind(connection_id)
            .bind(reserved)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(reserved)
    }

    pub(super) async fn settle_spend_reservations_inner(
        &self,
        attempt_id: AttemptId,
        now: DateTime<Utc>,
    ) -> Result<(), LlmProviderStoreError> {
        sqlx::query(
            "UPDATE llm_spend_reservations SET settled_at = $1 \
             WHERE attempt_id = $2 AND settled_at IS NULL",
        )
        .bind(now)
        .bind(attempt_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }
}
