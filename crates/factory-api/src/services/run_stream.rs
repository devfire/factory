//! Live append-only run events, transport-free: `/v1` and the Web UI frame the
//! same items as SSE.

use std::sync::Arc;
use std::time::Duration;

use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::RunEvent;
use tokio_stream::wrappers::ReceiverStream;

use crate::ApiState;
use crate::error::ApiError;
use crate::services::runs::validate_event_cursor;
use crate::services::stream::{ActiveSseGuard, SessionRef, StreamLoop, StreamScope, WaitOutcome};

/// Events read per store query.
pub const RUN_STREAM_BATCH_LIMIT: u32 = 100;

/// One item of a run's live stream.
#[derive(Debug)]
pub enum RunStreamItem {
    Event(RunEvent),
    /// One read's worth of events has been delivered; `seq` and `event_type`
    /// are those of the last one.
    BatchEnd {
        seq: i64,
        event_type: String,
    },
    /// A read failed; the stream stays open and retries after this delay.
    Retry(Duration),
    /// The run is finished and every event up to `seq` has been delivered.
    Done {
        seq: i64,
    },
}

/// The starting cursor: a `Last-Event-ID` header wins over `after_seq`.
pub fn initial_cursor(
    last_event_id: Option<&axum::http::HeaderValue>,
    after_seq: Option<i64>,
) -> Result<i64, ApiError> {
    let cursor = match last_event_id {
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .ok_or_else(|| ApiError::unprocessable("Last-Event-ID must be an integer"))?,
        None => after_seq.unwrap_or(0),
    };
    validate_event_cursor(cursor)
}

impl ApiState {
    /// A [`StreamLoop`] over this state's event bus, sessions and runs.
    #[must_use]
    pub fn stream_loop<T: Send>(&self, scope: StreamScope) -> (StreamLoop<T>, ReceiverStream<T>) {
        StreamLoop::new(
            &self.streams,
            Arc::clone(&self.identity_store),
            self.runs(),
            Arc::clone(&self.clock),
            scope,
        )
    }

    /// Follows the events of one run with `seq > cursor` until it finishes,
    /// the consumer goes away, the session or run stops being accessible, or
    /// the server shuts down.
    ///
    /// `503` when the global, per-tenant or per-session stream cap is reached,
    /// `404` for a run the tenant cannot see.
    pub async fn follow_run(
        &self,
        auth: AuthContext,
        session: SessionRef,
        run_id: RunId,
        cursor: i64,
    ) -> Result<ReceiverStream<RunStreamItem>, ApiError> {
        let permit = self.streams.quota.try_acquire(&auth, &session)?;
        self.runs().get(&auth, run_id).await?;
        let (stream, items) = self.stream_loop(StreamScope {
            auth,
            session,
            run_id: Some(run_id),
            min_read_gap: Duration::ZERO,
        });
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = ActiveSseGuard::enter();
            drive_run_events(stream, run_id, cursor).await;
        });
        Ok(items)
    }
}

/// Feeds `stream` with the events of run `id` after `cursor`.
pub async fn drive_run_events(mut stream: StreamLoop<RunStreamItem>, id: RunId, mut cursor: i64) {
    let my_tenant = stream.auth().tenant_id;
    loop {
        if !stream.revalidate_if_due().await {
            break;
        }
        // Read run status *before* listing events: if the run is already
        // terminal now, every final event was committed before `list_events`
        // runs, so once we drain a non-full batch we cannot miss any trailing
        // events. Conversely, if it finishes while we are listing or sending,
        // `already_terminal` is false and we loop again to fetch the rest
        // before emitting `Done`.
        let run = match stream.runs().get(stream.auth(), id).await {
            Ok(run) => run,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %my_tenant,
                    run_id = %id,
                    error = %err.detail,
                    "run events stream get_run failed"
                );
                if !stream.backoff_and_sleep(RunStreamItem::Retry).await {
                    break;
                }
                continue;
            }
        };
        let already_terminal = run.status.is_terminal();
        let events = match stream
            .runs()
            .events_after(stream.auth(), id, cursor, RUN_STREAM_BATCH_LIMIT)
            .await
        {
            Ok(events) => events,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %my_tenant,
                    run_id = %id,
                    cursor,
                    error = %err.detail,
                    "run events stream list_events failed"
                );
                if !stream.backoff_and_sleep(RunStreamItem::Retry).await {
                    break;
                }
                continue;
            }
        };
        stream.reset_backoff();
        let full_batch =
            events.len() >= usize::try_from(RUN_STREAM_BATCH_LIMIT).unwrap_or(usize::MAX);
        let mut last_event: Option<(i64, String)> = None;
        for event in events {
            cursor = event.seq;
            last_event = Some((event.seq, event.event_type.as_str().to_owned()));
            if !stream.send(RunStreamItem::Event(event)).await {
                return;
            }
        }
        if let Some((seq, event_type)) = last_event
            && !stream
                .send(RunStreamItem::BatchEnd { seq, event_type })
                .await
        {
            return;
        }
        if full_batch {
            if stream.is_stopped() {
                break;
            }
            continue;
        }
        if already_terminal {
            // Terminal + drained: tell the client to close instead
            // of reconnecting into an immediately-closing stream.
            stream.send(RunStreamItem::Done { seq: cursor }).await;
            break;
        }
        let current_cursor = cursor;
        match stream
            .wait_for_change(|ev| match ev {
                ChangeEvent::Run {
                    tenant_id,
                    run_id,
                    seq,
                } => *tenant_id == my_tenant && *run_id == id && *seq >= current_cursor,
                ChangeEvent::Resync => true,
                ChangeEvent::Workflow { .. }
                | ChangeEvent::WorkItem { .. }
                | ChangeEvent::Resource { .. }
                | ChangeEvent::TaskReady
                | ChangeEvent::CapacityFreed
                | ChangeEvent::TaskOutput { .. }
                | ChangeEvent::TraceSpans { .. }
                | ChangeEvent::TraceExport => false,
            })
            .await
        {
            WaitOutcome::Changed => {}
            WaitOutcome::Stopped => break,
        }
    }
}
