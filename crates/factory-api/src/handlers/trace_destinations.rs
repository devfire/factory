//! `/v1/trace-destinations`.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use factory_core::identity::AuthContext;
use factory_core::ids::TraceDestinationId;
use secrecy::SecretString;
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateTraceDestinationRequest, RequeueTraceExportsResponse, TraceAuthRequest,
    TraceDestinationListResponse, TraceDestinationResponse, UpdateTraceDestinationRequest,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::streams::sse;
use crate::handlers::{ApiJson, ApiPath};
use crate::services::stream::SessionRef;
use crate::services::trace_destinations::{AuthInput, CreateDestination, UpdateDestination};

fn secrets(headers: BTreeMap<String, String>) -> BTreeMap<String, SecretString> {
    headers
        .into_iter()
        .map(|(name, value)| (name, value.into()))
        .collect()
}

fn auth_input(request: TraceAuthRequest) -> AuthInput {
    match request {
        TraceAuthRequest::SignedToken => AuthInput::SignedToken,
        TraceAuthRequest::Basic {
            username,
            password,
            headers,
        } => AuthInput::Basic {
            username,
            password: password.into(),
            headers: secrets(headers),
        },
        TraceAuthRequest::Headers { headers } => AuthInput::Headers {
            headers: secrets(headers),
        },
    }
}

/// List the trace export destinations and how delivery to each is going.
#[utoipa::path(
    get,
    path = "/v1/trace-destinations",
    tag = "traces",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Destinations", body = TraceDestinationListResponse),
    )
)]
pub async fn list_trace_destinations(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<TraceDestinationListResponse>, ApiError> {
    Ok(Json(state.trace_destinations().list(&auth).await?.into()))
}

/// Add a destination that traces are exported to. Tenant admins only.
#[utoipa::path(
    post,
    path = "/v1/trace-destinations",
    tag = "traces",
    security(("bearer" = [])),
    request_body = CreateTraceDestinationRequest,
    responses(
        (status = 201, description = "Created", body = TraceDestinationResponse),
        (status = 403, description = "Not a tenant admin", body = ProblemDetails),
        (status = 409, description = "Name taken, or too many destinations", body = ProblemDetails),
        (status = 422, description = "Invalid name, endpoint or credential", body = ProblemDetails),
        (status = 503, description = "No token issuer or encryption key is configured", body = ProblemDetails),
    )
)]
pub async fn create_trace_destination(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(request): ApiJson<CreateTraceDestinationRequest>,
) -> Result<(StatusCode, Json<TraceDestinationResponse>), ApiError> {
    let destination = state
        .trace_destinations()
        .create(
            &auth,
            CreateDestination {
                name: request.name,
                endpoint: request.endpoint,
                auth: request.auth.map_or(AuthInput::SignedToken, auth_input),
                capture_content: request.capture_content,
                enabled: request.enabled,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(destination.into())))
}

/// Read one destination.
#[utoipa::path(
    get,
    path = "/v1/trace-destinations/{destination_id}",
    tag = "traces",
    security(("bearer" = [])),
    params(("destination_id" = Uuid, Path, description = "Destination UUID")),
    responses(
        (status = 200, description = "Destination", body = TraceDestinationResponse),
        (status = 404, description = "Destination not found", body = ProblemDetails),
    )
)]
pub async fn get_trace_destination(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<TraceDestinationResponse>, ApiError> {
    let destination = state
        .trace_destinations()
        .get(&auth, TraceDestinationId::from_uuid(id))
        .await?;
    Ok(Json(destination.into()))
}

/// Change a destination's name, content capture, authentication or whether it
/// is enabled. Tenant admins only.
#[utoipa::path(
    patch,
    path = "/v1/trace-destinations/{destination_id}",
    tag = "traces",
    security(("bearer" = [])),
    params(("destination_id" = Uuid, Path, description = "Destination UUID")),
    request_body = UpdateTraceDestinationRequest,
    responses(
        (status = 200, description = "Updated", body = TraceDestinationResponse),
        (status = 403, description = "Not a tenant admin", body = ProblemDetails),
        (status = 404, description = "Destination not found", body = ProblemDetails),
        (status = 409, description = "Name taken", body = ProblemDetails),
        (status = 422, description = "Invalid change", body = ProblemDetails),
        (status = 503, description = "No token issuer or encryption key is configured", body = ProblemDetails),
    )
)]
pub async fn update_trace_destination(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(request): ApiJson<UpdateTraceDestinationRequest>,
) -> Result<Json<TraceDestinationResponse>, ApiError> {
    let destination = state
        .trace_destinations()
        .update(
            &auth,
            TraceDestinationId::from_uuid(id),
            UpdateDestination {
                name: request.name,
                capture_content: request.capture_content,
                enabled: request.enabled,
                auth: request.auth.map(auth_input),
            },
        )
        .await?;
    Ok(Json(destination.into()))
}

/// Delete a destination and its queued exports. Tenant admins only.
#[utoipa::path(
    delete,
    path = "/v1/trace-destinations/{destination_id}",
    tag = "traces",
    security(("bearer" = [])),
    params(("destination_id" = Uuid, Path, description = "Destination UUID")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Not a tenant admin", body = ProblemDetails),
        (status = 404, description = "Destination not found", body = ProblemDetails),
    )
)]
pub async fn delete_trace_destination(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .trace_destinations()
        .delete(&auth, TraceDestinationId::from_uuid(id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Queue the dead letters of a destination again. Tenant admins only.
#[utoipa::path(
    post,
    path = "/v1/trace-destinations/{destination_id}/requeue",
    tag = "traces",
    security(("bearer" = [])),
    params(("destination_id" = Uuid, Path, description = "Destination UUID")),
    responses(
        (status = 200, description = "Queued again", body = RequeueTraceExportsResponse),
        (status = 403, description = "Not a tenant admin", body = ProblemDetails),
        (status = 404, description = "Destination not found", body = ProblemDetails),
    )
)]
pub async fn requeue_trace_exports(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<RequeueTraceExportsResponse>, ApiError> {
    let requeued = state
        .trace_destinations()
        .requeue(&auth, TraceDestinationId::from_uuid(id))
        .await?;
    Ok(Json(RequeueTraceExportsResponse { requeued }))
}

/// Follow the destinations and their delivery health live as Server-Sent
/// Events.
///
/// A `snapshot` event carries a `TraceDestinationListResponse`: one on
/// connecting, then one each time that list changes.
#[utoipa::path(
    get,
    path = "/v1/trace-destinations/events/stream",
    tag = "traces",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_trace_destinations(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
) -> Result<Response, ApiError> {
    let items = state.follow_trace_destinations(auth, session).await?;
    Ok(sse(items, TraceDestinationListResponse::from))
}
