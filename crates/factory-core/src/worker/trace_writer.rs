//! Writes a running step's trace spans in batches.
//!
//! Unlike live output this is not fenced by the lease: spans, like spend,
//! record what happened whoever owns the task now.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::WorkerDeps;
use super::commit::retry_transient_commit;
use crate::ids::AttemptId;
use crate::model::RetryPolicy;
use crate::ports::RunWorkerStore;
use crate::trace::{MAX_SPANS_PER_ATTEMPT, SpanRecord, TraceSink};

/// Undelivered spans held before records are dropped.
const SINK_CAPACITY: usize = 1_024;
/// Most spans one transaction writes.
const MAX_BATCH: usize = 200;
/// Spans arriving within this long of a first one are written with it.
const COALESCE: Duration = Duration::from_millis(200);
/// Longest wait for the last spans to be written after the step ended.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct TraceWriter {
    sink: TraceSink,
    stop: CancellationToken,
    writer: JoinHandle<()>,
}

impl TraceWriter {
    pub(super) fn start(deps: &WorkerDeps, attempt_id: AttemptId) -> Self {
        let (sink, spans) = TraceSink::channel(SINK_CAPACITY);
        let stop = CancellationToken::new();
        let writer = tokio::spawn(write_spans(
            Arc::clone(&deps.store),
            deps.config.commit_retry_policy.clone(),
            attempt_id,
            spans,
            stop.clone(),
        ));
        Self { sink, stop, writer }
    }

    pub(super) fn sink(&self) -> TraceSink {
        self.sink.clone()
    }

    /// Writes what the harness recorded, then stops taking more, even from
    /// a sink clone that is still alive.
    pub(super) async fn finish(self) {
        let Self {
            sink,
            stop,
            mut writer,
        } = self;
        stop.cancel();
        if tokio::time::timeout(FLUSH_TIMEOUT, &mut writer)
            .await
            .is_err()
        {
            warn!("trace spans were not flushed in time");
            writer.abort();
        }
        let dropped = sink.dropped();
        if dropped > 0 {
            metrics::counter!("factory_worker_trace_spans_dropped_total").increment(dropped);
            warn!(dropped, "trace spans dropped; their cost is still charged");
        }
    }
}

async fn write_spans(
    store: Arc<dyn RunWorkerStore>,
    retry: RetryPolicy,
    attempt_id: AttemptId,
    mut spans: mpsc::Receiver<SpanRecord>,
    stop: CancellationToken,
) {
    let mut remaining = MAX_SPANS_PER_ATTEMPT;
    let mut stopping = false;
    loop {
        let first = tokio::select! {
            biased;
            () = stop.cancelled(), if !stopping => {
                stopping = true;
                // Buffered spans are still received after closing.
                spans.close();
                continue;
            }
            next = spans.recv() => next,
        };
        let Some(first) = first else {
            return;
        };
        let mut batch = vec![first];
        if !stopping {
            tokio::select! {
                () = tokio::time::sleep(COALESCE) => {}
                () = stop.cancelled() => {}
            }
        }
        while batch.len() < MAX_BATCH
            && let Ok(span) = spans.try_recv()
        {
            batch.push(span);
        }
        batch.truncate(remaining);
        remaining -= batch.len();
        if batch.is_empty() {
            continue;
        }
        if let Err(err) = retry_transient_commit(&retry, "append_trace_spans", || {
            store.append_trace_spans(attempt_id, &batch)
        })
        .await
        {
            metrics::counter!("factory_worker_trace_spans_dropped_total")
                .increment(u64::try_from(batch.len()).unwrap_or(u64::MAX));
            warn!(error = %err, "failed to store trace spans");
        }
    }
}
