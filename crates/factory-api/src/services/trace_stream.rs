//! Live leaf spans of a run, transport-free: `/v1` and the Web UI frame the
//! same items as SSE.

use std::time::Duration;

use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::trace::{MAX_SPANS_PAGE, StoredSpan, TraceTotals};
use tokio_stream::wrappers::ReceiverStream;

use crate::ApiState;
use crate::error::ApiError;
use crate::services::stream::{ActiveSseGuard, SessionRef, StreamLoop, StreamScope, WaitOutcome};
use crate::services::traces::TraceService;

/// A cancelled or reclaimed attempt writes its last spans just after the run
/// has finished; a stream of a freshly finished run waits this long for them.
const LATE_SPAN_GRACE: Duration = Duration::from_secs(6);

/// One item of a run's span stream.
#[derive(Debug)]
pub enum TraceStreamItem {
    Span(Box<StoredSpan>),
    /// Updated totals covering the spans delivered up to `seq`.
    Totals {
        seq: i64,
        totals: TraceTotals,
    },
    /// A read failed; the stream stays open and retries after this delay.
    Retry(Duration),
    /// The run is finished and all stored spans up to `seq` were delivered.
    Done {
        seq: i64,
    },
}

impl ApiState {
    /// Follows the spans of one run with `seq > cursor` until the run
    /// finishes, the consumer goes away, the session or run stops being
    /// accessible, or the server shuts down.
    ///
    /// `503` when a stream cap is reached, `404` for a run the tenant cannot
    /// see.
    pub async fn follow_run_spans(
        &self,
        auth: AuthContext,
        session: SessionRef,
        run_id: RunId,
        cursor: i64,
    ) -> Result<ReceiverStream<TraceStreamItem>, ApiError> {
        let permit = self.streams.quota.try_acquire(&auth, &session)?;
        self.runs().get(&auth, run_id).await?;
        let traces = self.traces();
        let (stream, items) = self.stream_loop(StreamScope {
            auth,
            session,
            run_id: Some(run_id),
            min_read_gap: Duration::ZERO,
        });
        let now = self.now();
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = ActiveSseGuard::enter();
            drive_spans(stream, traces, run_id, cursor, now).await;
        });
        Ok(items)
    }
}

async fn drive_spans(
    mut stream: StreamLoop<TraceStreamItem>,
    traces: TraceService,
    id: RunId,
    mut cursor: i64,
    opened_at: chrono::DateTime<chrono::Utc>,
) {
    let tenant = stream.auth().tenant_id;
    let mut waited = false;
    loop {
        if !stream.revalidate_if_due().await {
            break;
        }
        // Status before spans: a run seen finished has notified its writes.
        let runs = stream.runs();
        let read = async {
            let run = runs.get(stream.auth(), id).await?;
            let page = traces
                .spans(stream.auth(), id, cursor, MAX_SPANS_PAGE)
                .await?;
            Ok::<_, ApiError>((run, page))
        };
        let (run, page) = match read.await {
            Ok(read) => read,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant,
                    run_id = %id,
                    cursor,
                    error = %err.detail,
                    "run span stream read failed"
                );
                if !stream.backoff_and_sleep(TraceStreamItem::Retry).await {
                    break;
                }
                continue;
            }
        };
        stream.reset_backoff();
        let mut delivered = false;
        for span in page.spans {
            cursor = span.seq;
            delivered = true;
            if !stream.send(TraceStreamItem::Span(Box::new(span))).await {
                return;
            }
        }
        if delivered && !send_totals(&mut stream, &traces, id, cursor).await {
            break;
        }
        if page.has_more {
            if stream.is_stopped() {
                break;
            }
            continue;
        }
        let finished = run.status.is_terminal();
        // Long finished, or already waited for stragglers.
        let settled = finished
            && (waited
                || (opened_at - run.updated_at)
                    .to_std()
                    .is_ok_and(|age| age > LATE_SPAN_GRACE));
        if settled {
            // Final totals, after the grace wait, so late spans and the
            // spend recorded for them are reflected before done.
            if !send_totals(&mut stream, &traces, id, cursor).await {
                break;
            }
            stream.send(TraceStreamItem::Done { seq: cursor }).await;
            break;
        }
        let wait = stream.wait_for_change(|event| changes_spans(event, tenant, id));
        let outcome = if finished {
            let Ok(outcome) = tokio::time::timeout(LATE_SPAN_GRACE, wait).await else {
                waited = true;
                continue;
            };
            outcome
        } else {
            wait.await
        };
        if matches!(outcome, WaitOutcome::Stopped) {
            break;
        }
    }
}

/// Sends the current totals, or nothing on a read failure (the next batch or
/// the final totals will carry them). Returns false when the consumer left.
async fn send_totals(
    stream: &mut StreamLoop<TraceStreamItem>,
    traces: &TraceService,
    id: RunId,
    seq: i64,
) -> bool {
    let tenant = stream.auth().tenant_id;
    let totals = match traces.get(stream.auth(), id).await {
        Ok(trace) => trace.totals,
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant,
                run_id = %id,
                error = %err.detail,
                "run span stream totals read failed"
            );
            return true;
        }
    };
    stream.send(TraceStreamItem::Totals { seq, totals }).await
}

/// New spans, or a run change that may have finished the run.
fn changes_spans(event: &ChangeEvent, tenant: uuid::Uuid, id: RunId) -> bool {
    match event {
        ChangeEvent::TraceSpans { tenant_id, run_id }
        | ChangeEvent::Run {
            tenant_id, run_id, ..
        } => *tenant_id == tenant && *run_id == id,
        ChangeEvent::Resync => true,
        ChangeEvent::Workflow { .. }
        | ChangeEvent::WorkItem { .. }
        | ChangeEvent::Resource { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::TaskOutput { .. }
        | ChangeEvent::TraceExport
        | ChangeEvent::CapacityFreed => false,
    }
}
