//! Live backlog streams for the work-item pages. Each `change` event tells the
//! page to refetch its server-rendered content.

use std::convert::Infallible;

use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::error::ApiError;
use factory_api::services::list_stream::{SnapshotItem, SnapshotStream};
use factory_core::identity::AuthContext;
use factory_core::ids::WorkItemId;
use tokio_stream::StreamExt;
use uuid::Uuid;

use super::session_ref;
use crate::WebState;
use crate::ui::backlog_filter;

fn sse<T: Send + 'static>(items: SnapshotStream<T>) -> impl IntoResponse {
    let events = items.map(|item| {
        Ok::<_, Infallible>(match item {
            SnapshotItem::Snapshot(_) => Event::default().event("change").data("{}"),
            SnapshotItem::Retry(delay) => Event::default().retry(delay),
        })
    });
    Sse::new(events).keep_alive(KeepAlive::default())
}

/// Signals changes to the items the backlog page lists.
///
/// # Errors
///
/// Returns a service-unavailable status when an SSE connection cap is reached,
/// and the store-derived `ApiError` when the first read fails.
pub async fn stream_work_items(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_work_items(auth, session_ref(&headers)?, backlog_filter())
        .await?;
    Ok(sse(items))
}

/// Signals changes to one work item.
///
/// # Errors
///
/// As [`stream_work_items`], and not-found for an item the tenant cannot see.
pub async fn stream_work_item(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_work_item(auth, session_ref(&headers)?, WorkItemId::from_uuid(id))
        .await?;
    Ok(sse(items))
}
