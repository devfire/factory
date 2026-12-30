use std::convert::Infallible;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::dto::{
    RUN_SPAN_EVENT, RUN_STREAM_DONE, RUN_TRACE_TOTALS_EVENT, SpanResponse, TraceTotalsEventResponse,
};
use factory_api::error::ApiError;
use factory_api::services::run_stream::initial_cursor;
use factory_api::services::trace_stream::TraceStreamItem;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use tokio_stream::StreamExt;
use uuid::Uuid;

use super::{SseEventsQuery, session_ref};
use crate::WebState;

/// Streams a run's model, tool, MCP and git spans over SSE as they are stored.
///
/// # Errors
///
/// As [`super::stream_run_events`].
pub async fn stream_run_spans(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let cursor = initial_cursor(headers.get("last-event-id"), query.after_seq)?;
    let items = state
        .api
        .follow_run_spans(
            auth,
            session_ref(&headers)?,
            RunId::from_uuid(run_id),
            cursor,
        )
        .await?;
    let events = items.map(|item| Ok::<_, Infallible>(frame(item)));
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

fn frame(item: TraceStreamItem) -> Event {
    let (seq, event) = match item {
        TraceStreamItem::Span(span) => {
            let span = SpanResponse::from(*span);
            (
                span.seq,
                Event::default().event(RUN_SPAN_EVENT).json_data(span),
            )
        }
        TraceStreamItem::Totals { seq, totals } => (
            seq,
            Event::default()
                .event(RUN_TRACE_TOTALS_EVENT)
                .json_data(TraceTotalsEventResponse {
                    seq,
                    totals: totals.into(),
                }),
        ),
        TraceStreamItem::Done { seq } => {
            (seq, Ok(Event::default().event(RUN_STREAM_DONE).data("{}")))
        }
        TraceStreamItem::Retry(delay) => return Event::default().retry(delay),
    };
    event.map_or_else(
        |err| {
            tracing::warn!(error = %err, "failed to encode a span");
            Event::default().comment("encoding failed")
        },
        |event| event.id(seq.to_string()),
    )
}
