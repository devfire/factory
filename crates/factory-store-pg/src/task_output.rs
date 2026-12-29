//! Live output of running steps: bounded per attempt while it runs, pruned
//! after it finishes.

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::{AttemptId, RunId, TaskId};
use factory_core::model::{LiveOutputChunk, OutputChunk, ProcessStream};
use factory_core::ports::LeaseFence;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, notify_change_tx};
use crate::fence::fence_task_tx;
use crate::prune::PRUNE_BATCH;

/// How long a finished attempt's chunks stay for followers still reading.
const FINISHED_OUTPUT_RETENTION: chrono::Duration = chrono::Duration::minutes(10);
/// Bounds one read.
const MAX_OUTPUT_QUERY: u32 = 500;

impl PgStore {
    pub(crate) async fn append_attempt_output_inner(
        &self,
        attempt_id: AttemptId,
        fence: &LeaseFence,
        chunks: &[OutputChunk],
        keep_bytes: usize,
    ) -> Result<(), RunStoreError> {
        let task_id = fence.task_id;
        let lease_owner = &fence.lease_owner;
        let lease_epoch = fence.lease_epoch;
        if chunks.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let task = fence_task_tx(&mut tx, task_id, lease_owner, lease_epoch).await?;
        let tenant_id: Uuid =
            sqlx::query_scalar("SELECT tenant_id FROM workflow_runs WHERE id = $1")
                .bind(task.run_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

        let count = i64::try_from(chunks.len()).map_err(|_| RunStoreError::InvalidData {
            message: "too many output chunks".to_owned(),
        })?;
        // The cursor row lock makes commit order equal sequence order.
        let next_seq: i64 = sqlx::query_scalar(
            "INSERT INTO run_output_cursors AS c (run_id, next_seq) VALUES ($1, 1 + $2) \
             ON CONFLICT (run_id) DO UPDATE SET next_seq = c.next_seq + $2 \
             RETURNING next_seq",
        )
        .bind(task.run_id)
        .bind(count)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let mut offset: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(end_offset), 0) FROM task_output_chunks WHERE attempt_id = $1",
        )
        .bind(attempt_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for (seq, chunk) in (next_seq - count..next_seq).zip(chunks) {
            offset = offset.saturating_add(i64::try_from(chunk.content.len()).unwrap_or(i64::MAX));
            sqlx::query(
                "INSERT INTO task_output_chunks \
                     (run_id, seq, task_id, attempt_id, stream, content, end_offset, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())",
            )
            .bind(task.run_id)
            .bind(seq)
            .bind(task_id.as_uuid())
            .bind(attempt_id.as_uuid())
            .bind(chunk.stream.as_db_str())
            .bind(&chunk.content)
            .bind(offset)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        // The newest chunk always survives.
        let keep = i64::try_from(keep_bytes).unwrap_or(i64::MAX);
        sqlx::query(
            "DELETE FROM task_output_chunks \
             WHERE attempt_id = $1 AND end_offset <= $2 AND end_offset < $3",
        )
        .bind(attempt_id.as_uuid())
        .bind(offset.saturating_sub(keep))
        .bind(offset)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        notify_change_tx(
            &mut tx,
            &ChangeEvent::TaskOutput {
                tenant_id,
                run_id: RunId::from_uuid(task.run_id),
            },
        )
        .await?;
        tx.commit().await.map_err(|e| map_sqlx_err(e).into())
    }

    pub(crate) async fn list_task_output_inner(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<LiveOutputChunk>, RunStoreError> {
        let rows = sqlx::query(
            "SELECT c.seq, c.task_id, c.attempt_id, t.state_name, c.stream, c.content, \
                    c.created_at \
             FROM task_output_chunks c \
             JOIN workflow_runs r ON r.id = c.run_id \
             JOIN workflow_tasks t ON t.id = c.task_id \
             WHERE c.run_id = $1 AND r.tenant_id = $2 AND c.seq > $3 \
             ORDER BY c.seq ASC LIMIT $4",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .bind(after_seq)
        .bind(i64::from(limit.clamp(1, MAX_OUTPUT_QUERY)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(chunk_from_row).collect()
    }
}

impl PgStore {
    /// Drops a batch of chunks of attempts that finished a while ago.
    pub(crate) async fn prune_task_output(&self, now: DateTime<Utc>) -> Result<u64, RunStoreError> {
        let Some(cutoff) = now.checked_sub_signed(FINISHED_OUTPUT_RETENTION) else {
            return Ok(0);
        };
        // A chunk is never newer than its attempt's end, so the `created_at`
        // bound only lets the index skip recent rows.
        let removed = sqlx::query(
            "DELETE FROM task_output_chunks \
             WHERE (run_id, seq) IN ( \
                 SELECT c.run_id, c.seq FROM task_output_chunks c \
                 JOIN task_attempts a ON a.id = c.attempt_id \
                 WHERE c.created_at <= $1 AND a.status <> 'running' \
                   AND COALESCE(a.finished_at, c.created_at) <= $1 \
                 ORDER BY c.created_at ASC LIMIT $2 \
             )",
        )
        .bind(cutoff)
        .bind(PRUNE_BATCH)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(removed.rows_affected())
    }
}

fn chunk_from_row(row: &PgRow) -> Result<LiveOutputChunk, RunStoreError> {
    let stream: String = row.try_get("stream").map_err(map_sqlx_err)?;
    let stream = match stream.as_str() {
        "stdout" => ProcessStream::Stdout,
        "stderr" => ProcessStream::Stderr,
        other => {
            return Err(RunStoreError::Decode {
                entity: "task_output_chunk",
                message: format!("unknown stream {other:?}"),
                source: None,
            });
        }
    };
    Ok(LiveOutputChunk {
        seq: row.try_get("seq").map_err(map_sqlx_err)?,
        task_id: TaskId::from_uuid(row.try_get("task_id").map_err(map_sqlx_err)?),
        attempt_id: AttemptId::from_uuid(row.try_get("attempt_id").map_err(map_sqlx_err)?),
        state_name: row.try_get("state_name").map_err(map_sqlx_err)?,
        stream,
        content: row.try_get("content").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}
