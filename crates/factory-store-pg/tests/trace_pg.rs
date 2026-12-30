//! Trace records (#266): the worker stores them as a step runs, totals always
//! add up to the run's cost, resends change nothing and pruning keeps totals.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use factory_core::error::{HarnessError, RunStoreError};
use factory_core::ids::{AttemptId, IdempotencyKey, RunId, WorkerId};
use factory_core::model::{CostUsd, HarnessRequest, OutputSink, TaskOutcome};
use factory_core::ports::{HarnessRunner, RunControlStore, RunWorkerStore};
use factory_core::trace::{
    ExportSource, ExportUnit, LlmCall, SpanDetail, SpanRecord, SpanStatus, TokenCounts, ToolCall,
    TraceSettings, TraceSink, TraceStore, assemble_trace, build_export_batch,
};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

mod common;
#[allow(dead_code)]
mod worker_support;

use common::test_auth;
use worker_support::{MovableClock, base_req};

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap()
}

fn usd(micros: i64) -> CostUsd {
    CostUsd::try_from_micros(micros).unwrap()
}

fn span(detail: SpanDetail, status: SpanStatus) -> SpanRecord {
    SpanRecord {
        id: Uuid::new_v4(),
        started_at: now(),
        duration_ms: 5,
        status,
        error: None,
        detail,
    }
}

fn llm(micros: i64) -> SpanRecord {
    span(
        SpanDetail::Llm(LlmCall {
            provider: "anthropic".to_owned(),
            model: Some("claude-x".to_owned()),
            response_model: None,
            response_id: Some("msg_1".to_owned()),
            finish_reason: Some("end_turn".to_owned()),
            http_status: Some(200),
            tokens: TokenCounts {
                input: 10,
                output: 20,
                ..TokenCounts::default()
            },
            cost: usd(micros),
            time_to_first_token_ms: Some(3),
            estimated: false,
        }),
        SpanStatus::Ok,
    )
}

fn hung_tool() -> SpanRecord {
    span(
        SpanDetail::Tool(ToolCall {
            name: "bash".to_owned(),
            call_id: "call-1".to_owned(),
            args_sha256: None,
        }),
        SpanStatus::Aborted,
    )
}

/// Makes two model calls and one tool call, then reports more spend than the
/// calls explain.
struct TracingHarness {
    exit_code: i32,
}

#[async_trait]
impl HarnessRunner for TracingHarness {
    async fn execute(
        &self,
        req: HarnessRequest,
        _deadline: Instant,
        _cancel: CancellationToken,
        _output: OutputSink,
        trace: TraceSink,
    ) -> Result<TaskOutcome, HarnessError> {
        trace.emit(llm(60_000));
        trace.emit(hung_tool());
        trace.emit(llm(30_000));
        Ok(TaskOutcome {
            exit_code: self.exit_code,
            stdout: "{\"type\":\"agent_start\"}\n".to_owned(),
            stderr: String::new(),
            cost_usd: Some(usd(100_000)),
            structured_output: None,
            collected_artifacts: req
                .expected_output_artifacts
                .into_iter()
                .map(|path| (path, b"# Plan".to_vec()))
                .collect(),
            published_revision: None,
            change_request_url: None,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }
}

/// One `DraftPlan` step run by a worker, whose command exits `exit_code`.
async fn traced_run(
    pool: PgPool,
    exit_code: i32,
) -> (Arc<PgStore>, factory_core::identity::AuthContext, RunId) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let (clock, _) = MovableClock::at(now());
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("worker-1").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(TracingHarness { exit_code }),
        clock,
        Arc::new(factory_core::events::BroadcastEventBus::default()),
    );
    let run_id = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("traced").unwrap(),
            &base_req(
                "walking-skeleton",
                include_str!("../../../examples/walking-skeleton.yaml"),
            ),
            now(),
        )
        .await
        .unwrap()
        .into_inner()
        .id;
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    (store, auth, run_id)
}

async fn attempt_of(pool: &PgStore, run_id: RunId) -> AttemptId {
    let id: Uuid =
        sqlx::query_scalar("SELECT attempt_id FROM trace_spans WHERE run_id = $1 LIMIT 1")
            .bind(run_id.as_uuid())
            .fetch_one(pool.pool())
            .await
            .unwrap();
    AttemptId::from_uuid(id)
}

#[sqlx::test(migrations = "./migrations")]
async fn totals_match_the_run_through_resends_and_pruning(pool: PgPool) {
    let (store, auth, run_id) = traced_run(pool, 0).await;

    let page = store.list_trace_spans(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(
        page.spans.iter().map(|s| s.seq).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    let trace = assemble_trace(store.load_trace_source(&auth, run_id).await.unwrap());
    assert_eq!(trace.totals.cost, usd(100_000));
    assert_eq!(trace.totals.attributed, usd(90_000));
    assert_eq!(trace.totals.unattributed, usd(10_000));
    assert_eq!(trace.totals.llm_calls, 2);

    // A resent batch stores nothing and counts nothing.
    let attempt = attempt_of(&store, run_id).await;
    let resent: Vec<SpanRecord> = page.spans.into_iter().map(|s| s.record).collect();
    store.append_trace_spans(attempt, &resent).await.unwrap();
    let again = assemble_trace(store.load_trace_source(&auth, run_id).await.unwrap());
    assert_eq!(again.totals, trace.totals);
    assert_eq!(again.models, trace.models);

    store
        .put_trace_settings(&auth, TraceSettings { retention_days: 1 }, now())
        .await
        .unwrap();
    // Span rows are stamped by the database clock.
    store
        .sweep_maintenance(Utc::now() + chrono::Duration::days(2), 50)
        .await
        .unwrap();
    let page = store.list_trace_spans(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(page.spans.len(), 0);
    assert!(page.pruned_at.is_some());
    let pruned = assemble_trace(store.load_trace_source(&auth, run_id).await.unwrap());
    assert_eq!(pruned.totals, trace.totals);
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_and_late_batches_are_kept_and_tenants_are_isolated(pool: PgPool) {
    let (store, auth, run_id) = traced_run(pool, 0).await;
    let attempt = attempt_of(&store, run_id).await;

    // Not lease-fenced: a cancelled or reclaimed attempt keeps its last spans.
    store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    let mut appends = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        appends.spawn(async move {
            let batch = [hung_tool(), hung_tool()];
            store.append_trace_spans(attempt, &batch).await
        });
    }
    for result in appends.join_all().await {
        result.unwrap();
    }
    let page = store.list_trace_spans(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(
        page.spans.iter().map(|s| s.seq).collect::<Vec<_>>(),
        (1..=19).collect::<Vec<i64>>()
    );

    let mut stranger = auth.clone();
    stranger.tenant_id = Uuid::new_v4();
    for result in [
        store
            .list_trace_spans(&stranger, run_id, 0, 100)
            .await
            .map(drop),
        store.load_trace_source(&stranger, run_id).await.map(drop),
    ] {
        assert!(
            matches!(result, Err(RunStoreError::RunNotFound(_))),
            "{result:?}"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn a_non_zero_exit_attempt_is_exported_as_an_error(pool: PgPool) {
    // #504: exit_code must reach the trace, and the exported attempt span
    // must carry an error_type instead of looking successful.
    let (store, auth, run_id) = traced_run(pool, 1).await;
    let attempt = attempt_of(&store, run_id).await;
    let source = store.load_trace_source(&auth, run_id).await.unwrap();
    assert_eq!(source.attempts[0].exit_code, Some(1));
    let batch = build_export_batch(
        auth.tenant_id,
        ExportUnit::Attempt(attempt),
        ExportSource {
            source,
            spans: Vec::new(),
            transcript: None,
        },
        false,
        false,
    );
    assert_eq!(
        batch
            .spans
            .first()
            .and_then(|span| span.error_type.as_deref()),
        Some("exit_1")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_failed_agent_step_keeps_its_transcript_per_attempt(pool: PgPool) {
    let (store, _auth, run_id) = traced_run(pool, 1).await;

    let paths: Vec<String> =
        sqlx::query_scalar("SELECT logical_path FROM artifacts WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert!(
        paths
            .iter()
            .any(|p| p.starts_with("logs/DraftPlan-") && p.ends_with("-attempt-1-stdout.jsonl")),
        "{paths:?}"
    );
}
