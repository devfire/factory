//! Attempt spend ledger: debits observed spend exactly once per attempt,
//! independently of the right to transition the task.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{AttemptId, RunId, TaskId};
use factory_core::model::{CostUsd, RunEventKind};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx};

impl PgStore {
    pub(crate) async fn record_attempt_spend_inner(
        &self,
        attempt_id: AttemptId,
        cost_usd: CostUsd,
        llm_debits: &[(Uuid, CostUsd)],
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        // Aggregate per connection; `BTreeMap` order also gives concurrent
        // debits one lock order over `llm_providers` rows.
        let mut per_connection: BTreeMap<Uuid, CostUsd> = BTreeMap::new();
        for &(connection_id, cost) in llm_debits {
            let total = per_connection.entry(connection_id).or_insert(CostUsd::ZERO);
            *total = total
                .checked_add(cost)
                .ok_or_else(|| RunStoreError::Backend {
                    message: format!("llm debit overflow for connection {connection_id}"),
                    source: None,
                })?;
        }
        per_connection.retain(|_, cost| !cost.is_zero());
        if cost_usd.is_zero() && per_connection.is_empty() {
            return Ok(());
        }

        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Lock in canonical (task, attempt, run) order (#316): the sweeper
        // takes `workflow_tasks` first and `task_attempts` second, and
        // `push_event_tx` below takes a `FOR KEY SHARE` lock on the task
        // via the `run_events.task_id` foreign key. Locking the attempt
        // first would invert that order and deadlock with the sweeper.
        // `task_id` is immutable, so reading it unlocked to find the task
        // to lock is safe.
        let task_uuid: Option<Uuid> =
            sqlx::query_scalar("SELECT task_id FROM task_attempts WHERE id = $1")
                .bind(attempt_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let Some(task_uuid) = task_uuid else {
            return Ok(());
        };
        let locked_task: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM workflow_tasks WHERE id = $1 FOR KEY SHARE")
                .bind(task_uuid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        if locked_task.is_none() {
            return Ok(());
        }
        // Deliberately unfenced: money already spent counts even when the
        // lease is gone. `cost_usd IS NULL` makes the debit one-shot.
        let task_id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE task_attempts SET cost_usd = $1 \
             WHERE id = $2 AND cost_usd IS NULL \
             RETURNING task_id",
        )
        .bind(cost_usd.as_micros())
        .bind(attempt_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(task_id) = task_id else {
            return Ok(());
        };

        let run_id: Uuid = sqlx::query_scalar(
            "UPDATE workflow_runs SET cost_usd = cost_usd + $1, updated_at = $2 \
             WHERE id = (SELECT run_id FROM workflow_tasks WHERE id = $3) \
             RETURNING id",
        )
        .bind(cost_usd.as_micros())
        .bind(now)
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        push_event_tx(
            &mut tx,
            RunId::from_uuid(run_id),
            Some(TaskId::from_uuid(task_id)),
            RunEventKind::SpendRecorded,
            serde_json::json!({ "cost_usd_micros": cost_usd.as_micros() }),
            now,
        )
        .await?;

        for (connection_id, cost) in per_connection {
            sqlx::query(
                "UPDATE llm_providers \
                 SET spent_micros_usd = spent_micros_usd + $1, updated_at = $3 \
                 WHERE id = $2",
            )
            .bind(cost.as_micros())
            .bind(connection_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        // The recorded spend takes over from the step-start reservation
        // (issue #524): freeing it in the same transaction avoids a
        // window where both spent and reserved count against the ceiling.
        sqlx::query(
            "UPDATE llm_spend_reservations SET settled_at = $1 \
             WHERE attempt_id = $2 AND settled_at IS NULL",
        )
        .bind(now)
        .bind(attempt_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(|e| map_sqlx_err(e).into())
    }

    /// Records a change-request URL unfenced, like spend: the pull
    /// request exists even when the run was cancelled and the lease
    /// fenced. Keeps the first non-empty URL.
    pub(crate) async fn record_published_change_request_inner(
        &self,
        run_id: RunId,
        url: &str,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        if url.trim().is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE workflow_runs \
             SET change_request_url = COALESCE(change_request_url, $1), updated_at = $2 \
             WHERE id = $3",
        )
        .bind(url)
        .bind(now)
        .bind(run_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }
}
