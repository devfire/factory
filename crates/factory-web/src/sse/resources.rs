//! Live streams for the pages that list tenant resources. Each `change` event
//! tells the page to refetch its server-rendered content.

use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::WorkflowId;
use factory_core::intake::MAX_SCHEDULES_PAGE;
use factory_core::repository::MAX_REPOSITORIES_PAGE;
use tokio_stream::StreamExt;
use uuid::Uuid;

use super::{session_ref, signal};
use crate::WebState;
use crate::ui::MAX_UI_RUNS;

/// Signals changes to a saved workflow's page: its runs, and the workflow
/// itself — a published revision, metadata or archive change, or a binding
/// change — so the page never shows a new revision above the old definition.
///
/// # Errors
///
/// Returns a service-unavailable status when an SSE connection cap is reached,
/// and the store-derived `ApiError` when the first read fails.
pub async fn stream_workflow_runs(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let session = session_ref(&headers)?;
    let workflow_id = WorkflowId::from_uuid(id);
    let runs = state
        .api
        .follow_runs(
            auth.clone(),
            session.clone(),
            Some(workflow_id),
            MAX_UI_RUNS,
        )
        .await?
        .map(|item| item.map(|_| ()));
    let workflow = state
        .api
        .follow_workflow(auth, session, workflow_id)
        .await?
        .map(|item| item.map(|_| ()));
    Ok(signal(runs.merge(workflow)))
}

/// Signals changes to the trace export page, including delivery health.
///
/// # Errors
///
/// As [`stream_workflow_runs`].
pub async fn stream_trace_destinations(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_trace_destinations(auth, session_ref(&headers)?)
        .await?;
    Ok(signal(items))
}

/// Signals changes to the schedules page.
///
/// # Errors
///
/// As [`stream_workflow_runs`].
pub async fn stream_schedules(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_schedules(auth, session_ref(&headers)?, None, MAX_SCHEDULES_PAGE)
        .await?;
    Ok(signal(items))
}

/// Signals changes to the registered repositories and, for admins (the only
/// ones shown them), the connected installations.
///
/// # Errors
///
/// As [`stream_workflow_runs`].
pub async fn stream_repositories(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let session = session_ref(&headers)?;
    let repositories = state
        .api
        .follow_repositories(auth.clone(), session.clone(), MAX_REPOSITORIES_PAGE)
        .await?
        .map(|item| item.map(|_| ()));
    let connections = if auth.role.is_admin() {
        let connections = state
            .api
            .follow_forge_connections(auth, session)
            .await?
            .map(|item| item.map(|_| ()));
        Some(connections)
    } else {
        None
    };
    Ok(signal(match connections {
        Some(connections) => Box::pin(repositories.merge(connections))
            as std::pin::Pin<Box<dyn tokio_stream::Stream<Item = _> + Send>>,
        None => Box::pin(repositories),
    }))
}

/// Signals changes to the LLM providers page.
///
/// # Errors
///
/// As [`stream_workflow_runs`].
pub async fn stream_llm_providers(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_llm_providers(auth, session_ref(&headers)?)
        .await?;
    Ok(signal(items))
}

/// Signals changes to the MCP servers page.
///
/// # Errors
///
/// As [`stream_workflow_runs`].
pub async fn stream_mcp_servers(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_mcp_servers(auth, session_ref(&headers)?)
        .await?;
    Ok(signal(items))
}

/// Signals changes to the skills page.
///
/// # Errors
///
/// As [`stream_workflow_runs`].
pub async fn stream_skills(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .api
        .follow_skills(auth, session_ref(&headers)?)
        .await?;
    Ok(signal(items))
}
