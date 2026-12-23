use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::error::ApiError;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::RunEvent;
use serde::Deserialize;
use uuid::Uuid;

use super::stream_loop::{ActiveSseGuard, SseLoop, WaitOutcome};
use crate::WebState;

const SSE_BATCH_LIMIT: u32 = 100;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SseEventsQuery {
    pub after_seq: Option<i64>,
}
/// Initial event cursor: `Last-Event-ID` header wins over `after_seq`.
fn initial_cursor(headers: &HeaderMap, query: &SseEventsQuery) -> Result<i64, ApiError> {
    let cursor = match headers.get("last-event-id") {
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
    Ok(cursor)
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
    let cursor = initial_cursor(&headers, &query)?;

    let permit = state.sse_quota.try_acquire(&auth, &headers)?;

    let id = RunId::from_uuid(run_id);
    let _ = state
        .api
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let (sse, stream) = SseLoop::new(&state, auth, &headers, Some(id), Duration::ZERO);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        drive_run_events_stream(sse, id, cursor).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

enum ChangeSend {
    Sent,
    Break,
    Return,
}

/// Sends one batch of domain events, advancing the cursor per event.
/// None means the sink closed (caller returns); Some(last) carries
/// the batch tail for the normalized change event.
async fn send_domain_events(
    sse: &mut SseLoop,
    id: RunId,
    my_tenant: Uuid,
    events: Vec<RunEvent>,
    cursor: &mut i64,
) -> Option<Option<(i64, String)>> {
    let mut last_event: Option<(i64, String)> = None;
    for ev in events {
        *cursor = ev.seq;
        last_event = Some((ev.seq, ev.event_type.clone()));
        let sse_ev = match Event::default()
            .id(ev.seq.to_string())
            .event(ev.event_type)
            .json_data(ev.payload_json)
        {
            Ok(sse_ev) => sse_ev,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %my_tenant,
                    run_id = %id,
                    seq = ev.seq,
                    error = %err,
                    "sse run events stream failed to serialize event payload"
                );
                continue;
            }
        };
        if !sse.send(sse_ev).await {
            return None;
        }
    }
    Some(last_event)
}

/// Sends the normalized per-batch change wake-up event.
async fn send_change_event(
    sse: &mut SseLoop,
    id: RunId,
    my_tenant: Uuid,
    seq: i64,
    event_type: &str,
) -> ChangeSend {
    let change_ev = match Event::default()
        .id(seq.to_string())
        .event("change")
        .json_data(serde_json::json!({
            "seq": seq,
            "event_type": event_type,
            "run_id": id.as_uuid(),
        })) {
        Ok(change_ev) => change_ev,
        Err(err) => {
            tracing::warn!(
                tenant_id = %my_tenant,
                run_id = %id,
                seq,
                error = %err,
                "sse run events stream failed to serialize change event"
            );
            return ChangeSend::Break;
        }
    };
    if sse.send(change_ev).await {
        ChangeSend::Sent
    } else {
        ChangeSend::Return
    }
}

/// Sends the terminal done event (serialize failures only log).
async fn send_done_event(sse: &mut SseLoop, id: RunId, my_tenant: Uuid, cursor: i64) {
    match Event::default()
        .id(cursor.to_string())
        .event("done")
        .json_data(serde_json::json!({
            "seq": cursor,
            "run_id": id.as_uuid(),
        })) {
        Ok(done_ev) => {
            sse.send(done_ev).await;
        }
        Err(err) => {
            tracing::warn!(
                tenant_id = %my_tenant,
                run_id = %id,
                seq = cursor,
                error = %err,
                "sse run events stream failed to serialize done event"
            );
        }
    }
}

async fn drive_run_events_stream(mut sse: SseLoop, id: RunId, mut cursor: i64) {
    let my_tenant = sse.auth.tenant_id;
    loop {
        if !sse.revalidate_if_due().await {
            break;
        }
        // Read run status *before* listing events: if the run is already
        // terminal now, every final event was committed before `list_events`
        // runs, so once we drain a non-full batch we cannot miss any trailing
        // events. Conversely, if it finishes while we are listing or sending,
        // `already_terminal` is false and we loop again to fetch the rest
        // before emitting `done`.
        let run = match sse.run_store.get_run(&sse.auth, id).await {
            Ok(run) => run,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %my_tenant,
                    run_id = %id,
                    error = %err,
                    "sse run events stream get_run failed"
                );
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            }
        };
        let already_terminal = run.status.is_terminal();
        let events = match sse
            .run_store
            .list_events(&sse.auth, id, cursor, SSE_BATCH_LIMIT)
            .await
        {
            Ok(events) => events,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %my_tenant,
                    run_id = %id,
                    cursor,
                    error = %err,
                    "sse run events stream list_events failed"
                );
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            }
        };
        sse.reset_backoff();
        let full_batch = events.len() >= usize::try_from(SSE_BATCH_LIMIT).unwrap_or(usize::MAX);
        let Some(last_event) =
            send_domain_events(&mut sse, id, my_tenant, events, &mut cursor).await
        else {
            return;
        };
        // Normalized wake-up for UI clients: named domain events cannot
        // be wildcard-listened to from `EventSource`, so one `change`
        // per batch tells the page to refetch the run fragment. Raw
        // domain events above stay for existing stream consumers.
        if let Some((seq, event_type)) = last_event {
            match send_change_event(&mut sse, id, my_tenant, seq, &event_type).await {
                ChangeSend::Sent => {}
                ChangeSend::Break => break,
                ChangeSend::Return => return,
            }
        }
        if full_batch {
            if sse.is_stopped() {
                break;
            }
            continue;
        }
        if already_terminal {
            // Terminal + drained: tell the client to close instead
            // of auto-reconnecting into an immediately-closing
            // stream.
            send_done_event(&mut sse, id, my_tenant, cursor).await;
            break;
        }
        let current_cursor = cursor;
        match sse
            .wait_for_change(|ev| match ev {
                ChangeEvent::Run {
                    tenant_id,
                    run_id,
                    seq,
                } => *tenant_id == my_tenant && *run_id == id && *seq >= current_cursor,
                ChangeEvent::Resync => true,
                ChangeEvent::Workflow { .. } => false,
            })
            .await
        {
            WaitOutcome::Changed => {}
            WaitOutcome::Stopped => break,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use factory_core::events::BroadcastEventBus;
    use factory_core::model::{RunEvent, RunStatus};
    use tokio_stream::StreamExt;
    use tokio_util::sync::CancellationToken;

    use crate::sse::stream_loop::SSE_RESYNC_INTERVAL;
    use crate::sse::test_support::*;

    #[tokio::test(start_paused = true)]
    async fn run_stream_does_not_drop_final_events_when_run_finishes_mid_batch() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(
            vec![],
            vec![make_event(run_id, 1, "run_started")],
        ));
        let (sse, body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            Some(run_id),
            Duration::ZERO,
        )
        .await;
        {
            let mut st = store.state.lock().unwrap();
            st.runs
                .push(make_run(auth.tenant_id, run_id, RunStatus::Running));
            // Simulate the run appending its final event and becoming terminal
            // after `list_events` has already snapshotted batch 1.
            st.finish_during_first_list_events =
                Some((run_id, make_event(run_id, 2, "run_succeeded")));
        }

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        assert!(
            output.contains("event: run_started"),
            "missing first event: {output}"
        );
        assert!(
            output.contains("event: run_succeeded"),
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
        let total = i64::from(SSE_BATCH_LIMIT) + 5;
        let events: Vec<RunEvent> = (1..=total)
            .map(|seq| make_event(run_id, seq, "step_logged"))
            .collect();
        let store = Arc::new(FakeStore::new(vec![], events));
        let (sse, body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            Some(run_id),
            Duration::ZERO,
        )
        .await;
        store.state.lock().unwrap().runs.push(make_run(
            auth.tenant_id,
            run_id,
            RunStatus::Succeeded,
        ));

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));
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
    async fn run_stream_recovers_from_missed_notification_via_periodic_resync() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(
            vec![],
            vec![make_event(run_id, 1, "run_started")],
        ));
        let (sse, mut body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            Some(run_id),
            Duration::ZERO,
        )
        .await;
        store
            .state
            .lock()
            .unwrap()
            .runs
            .push(make_run(auth.tenant_id, run_id, RunStatus::Running));

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));

        // Read initial batch (`run_started` + `change`) so the stream parks.
        let mut buf = String::new();
        while !buf.contains("event: change") {
            let chunk = body.next().await.unwrap().unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }

        // Mutate store WITHOUT publishing any ChangeEvent (simulating a dead LISTEN).
        {
            let mut st = store.state.lock().unwrap();
            st.events.push(make_event(run_id, 2, "run_succeeded"));
            st.runs[0].status = RunStatus::Succeeded;
        }

        // Advance paused time by the resync interval so the fallback timer fires.
        tokio::time::advance(SSE_RESYNC_INTERVAL).await;

        while let Some(chunk) = body.next().await {
            buf.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
        driver.await.unwrap();

        assert!(
            buf.contains("event: run_succeeded"),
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
            vec![make_event(run_id, 1, "run_succeeded")],
        ));
        let (sse, body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            Some(run_id),
            Duration::ZERO,
        )
        .await;
        {
            let mut st = store.state.lock().unwrap();
            st.runs
                .push(make_run(auth.tenant_id, run_id, RunStatus::Succeeded));
            st.fail_get_run_times = 1;
        }

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        assert!(
            output.contains("event: run_succeeded"),
            "missing event after retry: {output}"
        );
        assert!(
            output.contains("event: done"),
            "stream parked instead of finishing: {output}"
        );
    }
}
