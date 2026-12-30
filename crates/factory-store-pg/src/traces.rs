//! Trace spans, their usage totals, retention and reads.

use std::collections::BTreeMap;
use std::str::FromStr as _;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::{AttemptId, RunId, TaskId};
use factory_core::model::{AttemptStatus, CostUsd};
use factory_core::trace::{
    MAX_SPANS_PAGE_QUERY, SpanDetail, SpanRecord, SpanStatus, StoredSpan, TokenCounts,
    TraceApproval, TraceAttempt, TraceRun, TraceSettings, TraceSource, TraceSpanPage, TraceStore,
    TraceTask, UsageTotal,
};
use serde::de::DeserializeOwned;
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

mod prune;
mod source;

use crate::PgStore;
use crate::db::{map_sqlx_err, notify_change_tx};
use crate::mapping::ApprovalRow;

fn decode_error(entity: &'static str, message: String) -> RunStoreError {
    RunStoreError::Decode {
        entity,
        message,
        source: None,
    }
}

fn get<'r, T>(row: &'r PgRow, column: &str) -> Result<T, RunStoreError>
where
    T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>,
{
    row.try_get(column).map_err(|e| map_sqlx_err(e).into())
}

fn count(row: &PgRow, column: &str) -> Result<u64, RunStoreError> {
    let value: i64 = get(row, column)?;
    u64::try_from(value).map_err(|_| decode_error("trace", format!("negative {column}")))
}

fn json<T: DeserializeOwned>(row: &PgRow, column: &str) -> Result<T, RunStoreError> {
    let value: serde_json::Value = get(row, column)?;
    serde_json::from_value(value).map_err(|e| decode_error("trace", format!("{column}: {e}")))
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn status_from_str(status: &str) -> Result<SpanStatus, RunStoreError> {
    match status {
        "ok" => Ok(SpanStatus::Ok),
        "error" => Ok(SpanStatus::Error),
        "cancelled" => Ok(SpanStatus::Cancelled),
        "aborted" => Ok(SpanStatus::Aborted),
        "refused" => Ok(SpanStatus::Refused),
        other => Err(decode_error(
            "trace_span",
            format!("unknown status {other:?}"),
        )),
    }
}

/// The run, task and tenant an attempt belongs to.
// These are three different ids, named as the columns are.
#[allow(clippy::struct_field_names)]
struct Owner {
    run_id: Uuid,
    task_id: Uuid,
    tenant_id: Uuid,
}

#[derive(Default)]
struct Added {
    calls: u64,
    tokens: TokenCounts,
    cost_micros: i64,
}

/// Inserts one span unless its id is stored already. Returns whether it was.
async fn insert_span(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    attempt_id: AttemptId,
    seq: i64,
    span: &SpanRecord,
) -> Result<bool, RunStoreError> {
    let detail = serde_json::to_value(&span.detail)
        .map_err(|e| decode_error("trace_span", e.to_string()))?;
    let cost = match &span.detail {
        SpanDetail::Llm(call) => call.cost.as_micros(),
        SpanDetail::Tool(_) | SpanDetail::Mcp(_) | SpanDetail::Git(_) => 0,
    };
    let inserted = sqlx::query(
        "INSERT INTO trace_spans \
             (run_id, seq, id, tenant_id, task_id, attempt_id, kind, status, started_at, \
              duration_ms, error, cost_micros, detail, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NOW()) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(owner.run_id)
    .bind(seq)
    .bind(span.id)
    .bind(owner.tenant_id)
    .bind(owner.task_id)
    .bind(attempt_id.as_uuid())
    .bind(span.detail.kind())
    .bind(span.status.as_str())
    .bind(span.started_at)
    .bind(to_i64(span.duration_ms))
    .bind(span.error.as_deref())
    .bind(cost)
    .bind(detail)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(inserted.rows_affected() == 1)
}

async fn add_usage(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    attempt_id: AttemptId,
    totals: BTreeMap<(&str, &str), Added>,
) -> Result<(), RunStoreError> {
    for ((provider, model), added) in totals {
        sqlx::query(
            "INSERT INTO attempt_model_usage AS u \
                 (attempt_id, provider, model, run_id, tenant_id, calls, input_tokens, \
                  output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, \
                  cost_micros) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (attempt_id, provider, model) DO UPDATE SET \
                 calls = u.calls + EXCLUDED.calls, \
                 input_tokens = u.input_tokens + EXCLUDED.input_tokens, \
                 output_tokens = u.output_tokens + EXCLUDED.output_tokens, \
                 cache_read_tokens = u.cache_read_tokens + EXCLUDED.cache_read_tokens, \
                 cache_write_tokens = u.cache_write_tokens + EXCLUDED.cache_write_tokens, \
                 reasoning_tokens = u.reasoning_tokens + EXCLUDED.reasoning_tokens, \
                 cost_micros = u.cost_micros + EXCLUDED.cost_micros",
        )
        .bind(attempt_id.as_uuid())
        .bind(provider)
        .bind(model)
        .bind(owner.run_id)
        .bind(owner.tenant_id)
        .bind(to_i64(added.calls))
        .bind(to_i64(added.tokens.input))
        .bind(to_i64(added.tokens.output))
        .bind(to_i64(added.tokens.cache_read))
        .bind(to_i64(added.tokens.cache_write))
        .bind(to_i64(added.tokens.reasoning))
        .bind(added.cost_micros)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    }
    Ok(())
}

impl PgStore {
    pub(crate) async fn append_trace_spans_inner(
        &self,
        attempt_id: AttemptId,
        spans: &[SpanRecord],
    ) -> Result<(), RunStoreError> {
        if spans.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let owner = sqlx::query(
            "SELECT t.run_id, t.id AS task_id, r.tenant_id FROM task_attempts a \
             JOIN workflow_tasks t ON t.id = a.task_id \
             JOIN workflow_runs r ON r.id = t.run_id \
             WHERE a.id = $1",
        )
        .bind(attempt_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(owner) = owner else {
            return Ok(());
        };
        let owner = Owner {
            run_id: get(&owner, "run_id")?,
            task_id: get(&owner, "task_id")?,
            tenant_id: get(&owner, "tenant_id")?,
        };
        let count = to_i64(u64::try_from(spans.len()).unwrap_or(u64::MAX));
        let next_seq: i64 = sqlx::query_scalar(
            "INSERT INTO run_trace_cursors AS c (run_id, next_seq) VALUES ($1, 1 + $2) \
             ON CONFLICT (run_id) DO UPDATE SET next_seq = c.next_seq + $2 \
             RETURNING next_seq",
        )
        .bind(owner.run_id)
        .bind(count)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        // `BTreeMap` order also gives concurrent writers one lock order.
        let mut totals: BTreeMap<(&str, &str), Added> = BTreeMap::new();
        let mut inserted = false;
        for (seq, span) in (next_seq - count..next_seq).zip(spans) {
            if !insert_span(&mut tx, &owner, attempt_id, seq, span).await? {
                continue;
            }
            inserted = true;
            let SpanDetail::Llm(call) = &span.detail else {
                continue;
            };
            let model = call.model.as_deref().or(call.response_model.as_deref());
            let added = totals
                .entry((call.provider.as_str(), model.unwrap_or("unknown")))
                .or_default();
            added.calls += 1;
            added.tokens = added.tokens.saturating_add(call.tokens);
            added.cost_micros = added.cost_micros.saturating_add(call.cost.as_micros());
        }
        add_usage(&mut tx, &owner, attempt_id, totals).await?;
        if inserted {
            // Spans stored after the attempt was exported send it again.
            sqlx::query("SELECT factory_resend_trace_export($1)")
                .bind(attempt_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
            notify_change_tx(
                &mut tx,
                &ChangeEvent::TraceSpans {
                    tenant_id: owner.tenant_id,
                    run_id: RunId::from_uuid(owner.run_id),
                },
            )
            .await?;
        }
        tx.commit().await.map_err(|e| map_sqlx_err(e).into())
    }
}

fn span_from_row(row: &PgRow) -> Result<StoredSpan, RunStoreError> {
    let status: String = get(row, "status")?;
    Ok(StoredSpan {
        seq: get(row, "seq")?,
        task_id: TaskId::from_uuid(get(row, "task_id")?),
        attempt_id: AttemptId::from_uuid(get(row, "attempt_id")?),
        record: SpanRecord {
            id: get(row, "id")?,
            started_at: get(row, "started_at")?,
            duration_ms: count(row, "duration_ms")?,
            status: status_from_str(&status)?,
            error: get(row, "error")?,
            detail: json(row, "detail")?,
        },
    })
}

#[async_trait]
impl TraceStore for PgStore {
    async fn load_trace_source(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<TraceSource, RunStoreError> {
        self.trace_source(auth.tenant_id, run_id).await
    }

    async fn list_trace_spans(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<TraceSpanPage, RunStoreError> {
        let visible: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM workflow_runs WHERE id = $1 AND tenant_id = $2")
                .bind(run_id.as_uuid())
                .bind(auth.tenant_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        if visible.is_none() {
            return Err(RunStoreError::RunNotFound(run_id));
        }
        let rows = sqlx::query(
            "SELECT * FROM trace_spans WHERE run_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
        )
        .bind(run_id.as_uuid())
        .bind(after_seq)
        .bind(i64::from(limit.clamp(1, MAX_SPANS_PAGE_QUERY)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(TraceSpanPage {
            spans: rows.iter().map(span_from_row).collect::<Result<_, _>>()?,
            pruned_at: self.trace_pruned_at(run_id).await?,
        })
    }

    async fn trace_settings(&self, auth: &AuthContext) -> Result<TraceSettings, RunStoreError> {
        let days: Option<i32> = sqlx::query_scalar(
            "SELECT retention_days FROM tenant_trace_settings WHERE tenant_id = $1",
        )
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        days.map_or_else(
            || Ok(TraceSettings::default()),
            |days| {
                Ok(TraceSettings {
                    retention_days: u32::try_from(days).map_err(|_| {
                        decode_error("tenant_trace_settings", "retention_days".to_owned())
                    })?,
                })
            },
        )
    }

    async fn put_trace_settings(
        &self,
        auth: &AuthContext,
        settings: TraceSettings,
        now: DateTime<Utc>,
    ) -> Result<TraceSettings, RunStoreError> {
        auth.require_admin("changing trace settings")?;
        sqlx::query(
            "INSERT INTO tenant_trace_settings (tenant_id, retention_days, updated_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id) DO UPDATE \
             SET retention_days = EXCLUDED.retention_days, updated_at = EXCLUDED.updated_at",
        )
        .bind(auth.tenant_id)
        .bind(i32::try_from(settings.retention_days).unwrap_or(i32::MAX))
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(settings)
    }
}
