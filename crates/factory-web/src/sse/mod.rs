//! Cookie-authenticated SSE framing over the live streams of `factory-api`.

mod lists;
mod run_events;
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
mod work_items;

use axum::http::HeaderMap;
use factory_api::auth::hash_session_token;
use factory_api::error::ApiError;
use factory_api::services::stream::SessionRef;

pub use lists::{stream_runs, stream_workflows};
pub use run_events::{SseEventsQuery, stream_run_events};
pub use work_items::{stream_work_item, stream_work_items};

/// The browser session a stream is bound to.
fn session_ref(headers: &HeaderMap) -> Result<SessionRef, ApiError> {
    crate::auth::cookie_session_id(headers)
        .map(|raw| SessionRef(hash_session_token(&raw)))
        .ok_or_else(|| ApiError::unauthorized("no browser session"))
}
