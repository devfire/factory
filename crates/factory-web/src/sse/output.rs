use std::convert::Infallible;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::dto::{RUN_OUTPUT_EVENT, RUN_STREAM_DONE, TaskOutputResponse};
use factory_api::error::ApiError;
use factory_api::services::output_stream::OutputStreamItem;
use factory_api::services::run_stream::initial_cursor;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use tokio_stream::StreamExt;
use uuid::Uuid;

use super::{SseEventsQuery, session_ref};
use crate::WebState;

/// Streams the output of a run's steps over SSE while they work.
///
/// # Errors
///
/// As [`super::stream_run_events`].
pub async fn stream_run_output(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let cursor = initial_cursor(headers.get("last-event-id"), query.after_seq)?;
    let items = state
        .api
        .follow_run_output(
            auth,
            session_ref(&headers)?,
            RunId::from_uuid(run_id),
            cursor,
        )
        .await?;
    let events = items.map(|item| Ok::<_, Infallible>(frame(item)));
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

fn frame(item: OutputStreamItem) -> Event {
    let (seq, event) = match item {
        OutputStreamItem::Chunk(chunk) => (
            chunk.seq,
            Event::default()
                .event(RUN_OUTPUT_EVENT)
                .json_data(TaskOutputResponse::from(chunk)),
        ),
        OutputStreamItem::Done { seq } => {
            (seq, Ok(Event::default().event(RUN_STREAM_DONE).data("{}")))
        }
        OutputStreamItem::Retry(delay) => return Event::default().retry(delay),
    };
    event.map_or_else(
        |err| {
            tracing::warn!(seq, error = %err, "sse run output failed to serialize");
            Event::default().comment("unserializable output")
        },
        |event| event.id(seq.to_string()),
    )
}
