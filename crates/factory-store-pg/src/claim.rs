//! Claiming ready tasks, and setting aside the ones that cannot be decoded.

use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{RunId, TaskId, WorkerId};
use factory_core::model::{ClaimedTask, RunEventKind, TaskStatus};
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{checked_deadline, lease_ttl_micros, map_sqlx_err, push_event_tx};
use crate::mapping::{RevisionRow, RunRow, TaskRow};

/// How long an undecodable task is skipped before a replica tries it again.
const QUARANTINE_WINDOW: Duration = Duration::from_secs(300);
/// Bounds one claim call so the worker loop stays responsive to shutdown.
const MAX_QUARANTINES_PER_CLAIM: usize = 16;
const MAX_QUARANTINE_ERROR_CHARS: usize = 1024;

enum Attempt {
    Empty,
    Claimed(Box<ClaimedTask>),
    Undecodable {
        task_id: TaskId,
        run_id: RunId,
        error: StoreError,
    },
}

/// True when the stored row itself is at fault, so retrying cannot help.
fn is_undecodable(err: &StoreError) -> bool {
    matches!(err, StoreError::Decode { .. } | StoreError::Domain(_))
}

impl PgStore {
    pub(crate) async fn claim_next_task_impl(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        for _ in 0..MAX_QUARANTINES_PER_CLAIM {
            match self.try_claim(worker_id, lease_ttl, now).await? {
                Attempt::Empty => break,
                Attempt::Claimed(claimed) => return Ok(Some(*claimed)),
                Attempt::Undecodable {
                    task_id,
                    run_id,
                    error,
                } => self.quarantine_task(task_id, run_id, &error, now).await?,
            }
        }
        Ok(None)
    }

    async fn try_claim(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Attempt, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Fair across tenants: fewest running tasks first, then the tenant served
        // least recently (which decides when a single slot frees up), then FIFO.
        // Concurrent claims may read the same counts; the order self-corrects on
        // the next claim.
        // Fetched untyped so the ids survive a row that fails to decode.
        let maybe_row = sqlx::query(
            "WITH busy AS ( \
                 SELECT r.tenant_id, COUNT(*) AS running \
                 FROM workflow_tasks t JOIN workflow_runs r ON r.id = t.run_id \
                 WHERE t.status = 'running' \
                 GROUP BY r.tenant_id \
             ) \
             SELECT t.* FROM workflow_tasks t \
             JOIN workflow_runs r ON r.id = t.run_id \
             LEFT JOIN busy b ON b.tenant_id = r.tenant_id \
             LEFT JOIN tenant_claim_turns c ON c.tenant_id = r.tenant_id \
             WHERE t.status = 'ready' \
               AND (t.quarantined_until IS NULL OR t.quarantined_until <= $1) \
               AND r.status IN ('pending', 'running', 'waiting_approval') \
             ORDER BY COALESCE(b.running, 0), c.turn NULLS FIRST, t.created_at, t.id \
             FOR UPDATE OF t SKIP LOCKED \
             LIMIT 1",
        )
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = maybe_row else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(Attempt::Empty);
        };
        let task_id = TaskId::from_uuid(row.try_get::<Uuid, _>("id").map_err(map_sqlx_err)?);
        let run_id = RunId::from_uuid(row.try_get::<Uuid, _>("run_id").map_err(map_sqlx_err)?);

        match lease_row_tx(&mut tx, &row, worker_id, lease_ttl, now).await {
            Ok(claimed) => {
                tx.commit().await.map_err(map_sqlx_err)?;
                Ok(Attempt::Claimed(Box::new(claimed)))
            }
            Err(error) if is_undecodable(&error) => {
                tx.rollback().await.map_err(map_sqlx_err)?;
                Ok(Attempt::Undecodable {
                    task_id,
                    run_id,
                    error,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the task aside in its own transaction. The run event is written
    /// only the first time, so a permanently bad row does not flood it.
    async fn quarantine_task(
        &self,
        task_id: TaskId,
        run_id: RunId,
        error: &StoreError,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let until = checked_deadline(now, QUARANTINE_WINDOW, "quarantine")?;
        let message: String = error
            .to_string()
            .replace('\0', "")
            .chars()
            .take(MAX_QUARANTINE_ERROR_CHARS)
            .collect();
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // No row: another replica claimed or quarantined it in the meantime.
        let previous: Option<Option<String>> = sqlx::query_scalar(
            "SELECT quarantine_error FROM workflow_tasks \
             WHERE id = $1 AND status = 'ready' \
               AND (quarantined_until IS NULL OR quarantined_until <= $2) \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(task_id.as_uuid())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(previous) = previous else {
            return tx.rollback().await.map_err(map_sqlx_err);
        };

        sqlx::query(
            "UPDATE workflow_tasks \
             SET quarantined_until = $1, quarantine_error = $2, updated_at = $3 \
             WHERE id = $4",
        )
        .bind(until)
        .bind(&message)
        .bind(now)
        .bind(task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if previous.is_none() {
            push_event_tx(
                &mut tx,
                run_id,
                Some(task_id),
                RunEventKind::TaskQuarantined,
                serde_json::json!({ "error": message }),
                now,
            )
            .await?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;

        metrics::counter!("factory_store_tasks_quarantined_total").increment(1);
        tracing::error!(%task_id, %run_id, error = %message, "quarantined undecodable task");
        Ok(())
    }
}

/// Leases the selected row and loads everything the worker needs to run it.
async fn lease_row_tx(
    tx: &mut Transaction<'_, Postgres>,
    row: &PgRow,
    worker_id: &WorkerId,
    lease_ttl: Duration,
    now: DateTime<Utc>,
) -> Result<ClaimedTask, StoreError> {
    let mut task = TaskRow::from_row(row)
        .map_err(map_sqlx_err)?
        .into_domain()?;
    let new_epoch = task.lease_epoch.next();

    let lease_expires_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE workflow_tasks \
         SET status = 'running', lease_owner = $1, lease_epoch = $2, \
             lease_expires_at = NOW() + $3 * INTERVAL '1 microsecond', \
             last_heartbeat_at = NOW(), updated_at = $4, \
             quarantined_until = NULL, quarantine_error = NULL \
         WHERE id = $5 RETURNING lease_expires_at",
    )
    .bind(worker_id.as_str())
    .bind(new_epoch.as_i64())
    .bind(lease_ttl_micros(lease_ttl)?)
    .bind(now)
    .bind(task.id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    task.status = TaskStatus::Running;
    task.lease_owner = Some(worker_id.clone());
    task.lease_epoch = new_epoch;
    task.lease_expires_at = Some(lease_expires_at);
    task.updated_at = now;

    sqlx::query(
        "UPDATE workflow_runs SET status = 'running', updated_at = $1 \
         WHERE id = $2 AND status = 'pending'",
    )
    .bind(now)
    .bind(task.run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let run = sqlx::query_as::<_, RunRow>("SELECT * FROM workflow_runs WHERE id = $1")
        .bind(task.run_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .into_domain()?;

    let input_revision = if let Some(rev_id) = task.input_revision_id {
        sqlx::query_as::<_, RevisionRow>("SELECT * FROM workspace_revisions WHERE id = $1")
            .bind(rev_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
            .map(RevisionRow::into_domain)
            .transpose()?
    } else {
        None
    };

    push_event_tx(
        tx,
        task.run_id,
        Some(task.id),
        RunEventKind::TaskClaimed,
        serde_json::json!({
            "worker_id": worker_id.as_str(),
            "lease_epoch": new_epoch.as_i64(),
            "state_name": task.state_name.as_str(),
        }),
        now,
    )
    .await?;

    // Last write of the transaction: the tenant's row lock is held only until
    // commit, and nothing is locked after it, so it cannot deadlock.
    sqlx::query(
        "INSERT INTO tenant_claim_turns (tenant_id, turn) \
         VALUES ($1, nextval('tenant_claim_turn_seq')) \
         ON CONFLICT (tenant_id) DO UPDATE SET turn = EXCLUDED.turn",
    )
    .bind(run.tenant_id)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    Ok(ClaimedTask {
        tenant_id: run.tenant_id,
        run,
        task,
        input_revision,
        lease_owner: worker_id.clone(),
        lease_epoch: new_epoch,
    })
}
