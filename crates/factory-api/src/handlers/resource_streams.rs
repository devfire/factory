//! `/v1` live snapshot streams for the tenant's listed resources.

use axum::extract::{Extension, State};
use axum::response::Response;
use factory_core::identity::AuthContext;
use factory_core::ids::{RepositoryId, WorkflowId};
use factory_core::repository::MAX_REPOSITORIES_PAGE;
use serde::Deserialize;
use tokio_stream::StreamExt;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    DEFAULT_WORK_ITEMS_LIMIT, DEFAULT_WORKFLOWS_LIST_LIMIT, ForgeConnectionListResponse,
    LlmProviderListResponse, LlmProviderResponse, MAX_WORK_ITEMS_LIMIT, MAX_WORKFLOWS_LIST_LIMIT,
    McpServerListResponse, McpServerResponse, RepositoryListResponse, ScheduleListResponse,
    ScheduleResponse, SkillListResponse, SkillResponse, WorkflowListResponse, WorkflowPageResponse,
    WorkflowResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::streams::sse;
use crate::handlers::{
    ApiPath, ApiQuery, encode_repository_cursor, encode_schedule_cursor, encode_skill_cursor,
    encode_workflow_cursor, keyset_page, validate_limit,
};
use factory_core::error::StoreError;

use crate::services::list_stream::SnapshotItem;
use crate::services::stream::{SSE_MIN_READ_GAP, SessionRef};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StreamWorkflowsQuery {
    /// Only the active workflow with exactly this name.
    pub name: Option<String>,
    /// Maximum number of workflows in each snapshot (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StreamSchedulesQuery {
    /// Filter by registered repository UUID.
    pub repository_id: Option<Uuid>,
    /// Maximum number of schedules in each snapshot (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StreamRepositoriesQuery {
    /// Maximum number of repositories in each snapshot (default 100).
    #[param(minimum = 1, maximum = 500)]
    pub limit: Option<u32>,
}

/// Follow the saved workflows live as Server-Sent Events.
///
/// A `snapshot` event carries a `WorkflowListResponse`: one on connecting,
/// then one each time that list changes.
#[utoipa::path(
    get,
    path = "/v1/workflows/events/stream",
    tag = "workflows",
    security(("bearer" = [])),
    params(StreamWorkflowsQuery),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_workflows(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiQuery(query): ApiQuery<StreamWorkflowsQuery>,
) -> Result<Response, ApiError> {
    let limit = validate_limit(
        query.limit,
        DEFAULT_WORKFLOWS_LIST_LIMIT,
        MAX_WORKFLOWS_LIST_LIMIT,
    )?;
    let items = state
        .follow_workflows(auth, session, query.name, limit + 1)
        .await?;
    Ok(sse(items, move |workflows| {
        let (workflows, next_cursor) = keyset_page(workflows, limit, encode_workflow_cursor);
        WorkflowListResponse {
            workflows: workflows.into_iter().map(WorkflowResponse::from).collect(),
            next_cursor,
        }
    }))
}

/// Follow one saved workflow live as Server-Sent Events.
///
/// A `snapshot` event carries a `WorkflowPageResponse`: one on connecting,
/// then one each time the workflow's revision, metadata or bindings change.
/// The stream ends when the workflow or session stops being accessible or
/// the server shuts down.
#[utoipa::path(
    get,
    path = "/v1/workflows/{workflow_id}/events/stream",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 404, description = "Workflow not found", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiPath(workflow_id): ApiPath<Uuid>,
) -> Result<Response, ApiError> {
    let items = state
        .follow_workflow(auth, session, WorkflowId::from_uuid(workflow_id))
        .await?;
    Ok(sse(items, WorkflowPageResponse::from))
}

/// Follow the schedules live as Server-Sent Events.
///
/// A `snapshot` event carries a `ScheduleListResponse`: one on connecting,
/// then one each time a listed schedule changes or fires.
#[utoipa::path(
    get,
    path = "/v1/schedules/events/stream",
    tag = "schedules",
    security(("bearer" = [])),
    params(StreamSchedulesQuery),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_schedules(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiQuery(query): ApiQuery<StreamSchedulesQuery>,
) -> Result<Response, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT)?;
    let repository_id = query.repository_id.map(RepositoryId::from_uuid);
    let items = state
        .follow_schedules(auth, session, repository_id, limit + 1)
        .await?;
    Ok(sse(items, move |schedules| {
        let (schedules, next_cursor) = keyset_page(schedules, limit, encode_schedule_cursor);
        ScheduleListResponse {
            schedules: schedules.into_iter().map(ScheduleResponse::from).collect(),
            next_cursor,
        }
    }))
}

/// Follow the registered repositories live as Server-Sent Events.
///
/// A `snapshot` event carries a `RepositoryListResponse`: one on connecting,
/// then one each time that list changes.
#[utoipa::path(
    get,
    path = "/v1/repositories/events/stream",
    tag = "repositories",
    security(("bearer" = [])),
    params(StreamRepositoriesQuery),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_repositories(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiQuery(query): ApiQuery<StreamRepositoriesQuery>,
) -> Result<Response, ApiError> {
    let limit = validate_limit(query.limit, 100, MAX_REPOSITORIES_PAGE)?;
    let items = state.follow_repositories(auth, session, limit + 1).await?;
    Ok(sse(items, move |repositories| {
        let (repositories, next_cursor) =
            keyset_page(repositories, limit, encode_repository_cursor);
        RepositoryListResponse {
            repositories: repositories.into_iter().map(Into::into).collect(),
            next_cursor,
        }
    }))
}

/// Follow the connected forge installations live as Server-Sent Events.
///
/// A `snapshot` event carries a `ForgeConnectionListResponse`: one on
/// connecting, then one each time that list changes.
#[utoipa::path(
    get,
    path = "/v1/forge/connections/events/stream",
    tag = "repositories",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_forge_connections(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
) -> Result<Response, ApiError> {
    let items = state.follow_forge_connections(auth, session).await?;
    Ok(sse(items, |connections| ForgeConnectionListResponse {
        connections: connections.into_iter().map(Into::into).collect(),
    }))
}

/// Follow the LLM provider connections live as Server-Sent Events.
///
/// A `snapshot` event carries a `LlmProviderListResponse`: one on connecting,
/// then one each time a connection's state or spend changes.
#[utoipa::path(
    get,
    path = "/v1/llm-providers/events/stream",
    tag = "llm-providers",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_llm_providers(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
) -> Result<Response, ApiError> {
    let items = state.follow_llm_providers(auth, session).await?;
    Ok(sse(items, |connections| LlmProviderListResponse {
        llm_providers: connections.iter().map(LlmProviderResponse::from).collect(),
    }))
}

/// Follow the MCP servers live as Server-Sent Events.
///
/// A `snapshot` event carries a `McpServerListResponse`: one on connecting,
/// then one each time a server or its OAuth state changes.
#[utoipa::path(
    get,
    path = "/v1/mcp-servers/events/stream",
    tag = "mcp-servers",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_mcp_servers(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
) -> Result<Response, ApiError> {
    let items = state.follow_mcp_servers(auth, session).await?;
    Ok(sse(items, |servers| McpServerListResponse {
        mcp_servers: servers.iter().map(McpServerResponse::from).collect(),
    }))
}

/// Follow the tenant's skills live as Server-Sent Events.
///
/// A `snapshot` event carries a `SkillListResponse`: one on connecting, then
/// one each time that list changes.
#[utoipa::path(
    get,
    path = "/v1/skills/events/stream",
    tag = "skills",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_skills(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
) -> Result<Response, ApiError> {
    let items = state.follow_skills(auth, session).await?;
    let items = items.map(|item| match item {
        SnapshotItem::Snapshot(skills) => {
            let (skills, next_cursor) = keyset_page(
                skills,
                factory_core::skill::MAX_SKILLS_PAGE_QUERY - 1,
                encode_skill_cursor,
            );
            match skills
                .iter()
                .map(|skill| SkillResponse::try_from(skill).map_err(StoreError::from))
                .collect::<Result<Vec<_>, StoreError>>()
            {
                Ok(skills) => SnapshotItem::Snapshot(SkillListResponse {
                    skills,
                    next_cursor,
                }),
                Err(err) => {
                    tracing::warn!(error = %err, "skills snapshot render failed; retrying stream");
                    SnapshotItem::Retry(SSE_MIN_READ_GAP)
                }
            }
        }
        SnapshotItem::Retry(delay) => SnapshotItem::Retry(delay),
    });
    Ok(sse(items, |response: SkillListResponse| response))
}
