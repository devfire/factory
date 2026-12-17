use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::error::ApiError;
use factory_core::ids::RunId;
use factory_core::model::RunStatus;
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::WebState;

const SSE_CHANNEL_CAPACITY: usize = 32;
const SSE_BATCH_LIMIT: u32 = 100;
const SSE_POLL_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SseEventsQuery {
    pub after_seq: Option<i64>,
}

struct ActiveSseGuard;
impl ActiveSseGuard {
    fn enter() -> Self {
        metrics::gauge!("factory_sse_connections_active").increment(1.0);
        Self
    }
}
impl Drop for ActiveSseGuard {
    fn drop(&mut self) {
        metrics::gauge!("factory_sse_connections_active").decrement(1.0);
    }
}

fn is_terminal(status: &RunStatus) -> bool {
    match status {
        RunStatus::Pending | RunStatus::Running | RunStatus::WaitingApproval { .. } => false,
        RunStatus::Succeeded
        | RunStatus::Failed { .. }
        | RunStatus::Cancelled
        | RunStatus::TimedOut => true,
    }
}

/// Streams append-only `run_events` over SSE, replaying from `Last-Event-ID` or `after_seq`.
///
/// # Errors
///
/// Returns `ApiError` with an unprocessable status when `Last-Event-ID` is not
/// an integer or `after_seq` is negative, and the store-derived `ApiError`
/// when the run lookup fails (for example, the run does not exist or the
/// backend is unavailable).
pub async fn stream_run_events(

    State(state): State<WebState>,
    Path(run_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let mut cursor = match headers.get("last-event-id") {
        Some(val) => val
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .ok_or_else(|| ApiError::unprocessable("Last-Event-ID must be an integer"))?,
        None => query.after_seq.unwrap_or(0),
    };
    if cursor < 0 {
        return Err(ApiError::unprocessable("after_seq must be >= 0"));
    }

    let id = RunId::from_uuid(run_id);
    let _ = state.api.run_store.get_run(id).await.map_err(|e| ApiError::from_store(e, None))?;

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(SSE_CHANNEL_CAPACITY);
    let run_store = state.api.run_store.clone();
    let cancel = state.cancel.clone();

    tokio::spawn(async move {
        let _guard = ActiveSseGuard::enter();
        loop {
            let Ok(events) = run_store.list_events(id, cursor, SSE_BATCH_LIMIT).await else { break };
            let had_events = !events.is_empty();
            for ev in events {
                cursor = ev.seq;
                let Ok(sse_ev) = Event::default().id(ev.seq.to_string()).event(ev.event_type).json_data(ev.payload_json) else { continue };
                if tx.send(Ok(sse_ev)).await.is_err() { return; }
            }
            if !had_events {
                if let Ok(run) = run_store.get_run(id).await && is_terminal(&run.status) { break; }
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tx.closed() => break,
                    () = tokio::time::sleep(SSE_POLL_INTERVAL) => {}
                }
            } else if cancel.is_cancelled() || tx.is_closed() {
                break;
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}
