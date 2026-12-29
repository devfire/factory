use std::convert::Infallible;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::error::ApiError;
use factory_api::services::run_stream::{RunStreamItem, initial_cursor};
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use serde::Deserialize;
use tokio_stream::StreamExt;
use uuid::Uuid;

use super::session_ref;
use crate::WebState;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SseEventsQuery {
    pub after_seq: Option<i64>,
}

/// The browser framing of one stream item. Named domain events cannot be
/// wildcard-listened to from `EventSource`, so each batch is followed by one
/// `change` event that tells the page to refetch the run fragment.
pub(super) fn frame(run_id: RunId, item: RunStreamItem) -> Option<Event> {
    let (seq, name, data) = match item {
        RunStreamItem::Event(ev) => (
            ev.seq,
            ev.event_type.as_str().to_owned(),
            ev.payload_json,
        ),
        RunStreamItem::BatchEnd { seq, event_type } => (
            seq,
            "change".to_owned(),
            serde_json::json!({
                "seq": seq,
                "event_type": event_type,
                "run_id": run_id.as_uuid(),
            }),
        ),
        RunStreamItem::Done { seq } => (
            seq,
            "done".to_owned(),
            serde_json::json!({ "seq": seq, "run_id": run_id.as_uuid() }),
        ),
        RunStreamItem::Retry(delay) => return Some(Event::default().retry(delay)),
    };
    match Event::default()
        .id(seq.to_string())
        .event(name)
        .json_data(data)
    {
        Ok(event) => Some(event),
        Err(err) => {
            tracing::warn!(
                run_id = %run_id,
                seq,
                error = %err,
                "sse run events stream failed to serialize an event"
            );
            None
        }
    }
}

/// Streams append-only `run_events` over SSE, replaying from `Last-Event-ID` or `after_seq`.
///
/// # Errors
///
/// Returns `ApiError` with an unprocessable status when `Last-Event-ID` is not
/// an integer or `after_seq` is negative, and the store-derived `ApiError`
/// when the run lookup fails (for example, the run does not exist or the
/// backend is unavailable), and a service-unavailable status when the
/// global, per-tenant, or per-session SSE connection cap is reached.
pub async fn stream_run_events(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let cursor = initial_cursor(headers.get("last-event-id"), query.after_seq)?;
    let id = RunId::from_uuid(run_id);
    let items = state
        .api
        .follow_run(auth, session_ref(&headers)?, id, cursor)
        .await?;
    let events = items.filter_map(move |item| frame(id, item).map(Ok::<_, Infallible>));
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use factory_core::events::{BroadcastEventBus, ChangeEvent};
    use factory_core::model::{RunEvent, RunStatus};
    use tokio_stream::StreamExt;
    use tokio_util::sync::CancellationToken;

    use crate::sse::test_support::*;
    use factory_api::services::run_stream::{RUN_STREAM_BATCH_LIMIT, drive_run_events};

    #[tokio::test(start_paused = true)]
    async fn run_stream_does_not_drop_final_events_when_run_finishes_mid_batch() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(
            vec![],
            vec![make_event(run_id, 1, "RunCreated")],
        ));
        let (sse, body, auth) =
            build_run_loop(store.clone(), &bus, cancel.clone(), run_id, Duration::ZERO).await;
        {
            let mut st = store.state.lock().unwrap();
            st.runs
                .push(make_run(auth.tenant_id, run_id, RunStatus::Running));
            // Simulate the run appending its final event and becoming terminal
            // after `list_events` has already snapshotted batch 1.
            st.finish_during_first_list_events =
                Some((run_id, make_event(run_id, 2, "RunCompleted")));
        }

        // The notification the appending transaction would send. It arrives
        // while the driver is still reading, and must not be lost.
        bus.publish(ChangeEvent::Run {
            tenant_id: auth.tenant_id,
            run_id,
            seq: 2,
        });

        let driver = tokio::spawn(drive_run_events(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        assert!(
            output.contains("event: RunCreated"),
            "missing first event: {output}"
        );
        assert!(
            output.contains("event: RunCompleted"),
            "final event dropped when run finished mid-batch: {output}"
        );
        assert!(
            output.contains("event: done") && output.contains("\"seq\":2"),
            "done must follow the final event seq=2: {output}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_drains_full_batches_before_done_on_terminal_run() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let total = i64::from(RUN_STREAM_BATCH_LIMIT) + 5;
        let events: Vec<RunEvent> = (1..=total)
            .map(|seq| make_event(run_id, seq, "StepCompleted"))
            .collect();
        let store = Arc::new(FakeStore::new(vec![], events));
        let (sse, body, auth) =
            build_run_loop(store.clone(), &bus, cancel.clone(), run_id, Duration::ZERO).await;
        store.state.lock().unwrap().runs.push(make_run(
            auth.tenant_id,
            run_id,
            RunStatus::Succeeded,
        ));

        let driver = tokio::spawn(drive_run_events(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        let last_event_pos = output
            .find(&format!("\"seq\":{total}"))
            .expect("must emit final event beyond first full batch");
        let done_pos = output.find("event: done").expect("must emit done");
        assert!(
            last_event_pos < done_pos,
            "done emitted before draining all batches: {output}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_recovers_from_missed_notification_on_resync() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(
            vec![],
            vec![make_event(run_id, 1, "RunCreated")],
        ));
        let (sse, mut body, auth) =
            build_run_loop(store.clone(), &bus, cancel.clone(), run_id, Duration::ZERO).await;
        store
            .state
            .lock()
            .unwrap()
            .runs
            .push(make_run(auth.tenant_id, run_id, RunStatus::Running));

        let driver = tokio::spawn(drive_run_events(sse, run_id, 0));

        // Read initial batch (`RunCreated` + `change`) so the stream parks.
        let mut buf = String::new();
        while !buf.contains("event: change") {
            let chunk = body.next().await.unwrap().unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }

        // Mutate store WITHOUT publishing any ChangeEvent (simulating a dead LISTEN).
        {
            let mut st = store.state.lock().unwrap();
            st.events.push(make_event(run_id, 2, "RunCompleted"));
            st.runs[0].status = RunStatus::Succeeded;
        }

        // Advance paused time by the resync interval so the fallback timer fires.
        // What the listener publishes once it notices it missed something.
        bus.publish(ChangeEvent::Resync);

        while let Some(chunk) = body.next().await {
            buf.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
        driver.await.unwrap();

        assert!(
            buf.contains("event: RunCompleted"),
            "missed resync event: {buf}"
        );
        assert!(
            buf.contains("event: done"),
            "missed done after resync: {buf}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_recovers_from_transient_get_run_error_on_finished_run() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(
            vec![],
            vec![make_event(run_id, 1, "RunCompleted")],
        ));
        let (sse, body, auth) =
            build_run_loop(store.clone(), &bus, cancel.clone(), run_id, Duration::ZERO).await;
        {
            let mut st = store.state.lock().unwrap();
            st.runs
                .push(make_run(auth.tenant_id, run_id, RunStatus::Succeeded));
            st.fail_get_run_times = 1;
        }

        let driver = tokio::spawn(drive_run_events(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        assert!(
            output.contains("event: RunCompleted"),
            "missing event after retry: {output}"
        );
        assert!(
            output.contains("event: done"),
            "stream parked instead of finishing: {output}"
        );
    }
}
