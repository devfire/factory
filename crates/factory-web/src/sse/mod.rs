//! Cookie-authenticated SSE framing over the live streams of `factory-api`.

mod lists;
mod output;
mod resources;
mod run_events;
mod spans;
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
mod work_items;

use std::convert::Infallible;

use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::auth::hash_session_token;
use factory_api::error::ApiError;
use factory_api::services::list_stream::SnapshotItem;
use factory_api::services::stream::SessionRef;
use tokio_stream::{Stream, StreamExt};

pub use lists::{stream_runs, stream_workflows};
pub use output::stream_run_output;
pub use resources::{
    stream_llm_providers, stream_mcp_servers, stream_repositories, stream_schedules, stream_skills,
    stream_trace_destinations, stream_workflow_runs,
};
pub use run_events::{SseEventsQuery, stream_run_events};
pub use spans::stream_run_spans;
pub use work_items::{stream_work_item, stream_work_items};

/// The browser session a stream is bound to.
fn session_ref(headers: &HeaderMap) -> Result<SessionRef, ApiError> {
    crate::auth::cookie_session_id(headers)
        .map(|raw| SessionRef(hash_session_token(&raw)))
        .ok_or_else(|| ApiError::unauthorized("no browser session"))
}

/// Frames each snapshot as a bare `change` event: the page then refetches its
/// server-rendered content.
fn signal<T: Send + 'static>(
    items: impl Stream<Item = SnapshotItem<T>> + Send + 'static,
) -> impl IntoResponse {
    let events = items.map(|item| {
        Ok::<_, Infallible>(match item {
            SnapshotItem::Snapshot(_) => Event::default().event("change").data("{}"),
            SnapshotItem::Retry(delay) => Event::default().retry(delay),
        })
    });
    Sse::new(events).keep_alive(KeepAlive::default())
}
