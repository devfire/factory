//! `/v1/schedules` endpoints (tenant admin for mutations).

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{RepositoryId, ScheduleId};
use factory_core::intake::MAX_RECENT_SCHEDULE_FIRINGS;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateScheduleRequest, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT, ScheduleListResponse,
    ScheduleResponse, UpdateScheduleRequest,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, decode_schedule_cursor, encode_schedule_cursor, keyset_page,
    validate_limit,
};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListSchedulesQuery {
    /// Filter by registered repository UUID.
    pub repository_id: Option<Uuid>,
    /// Maximum number of schedules to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    pub cursor: Option<String>,
}

/// Create a recurring schedule for a registered repository (tenant admin only).
#[utoipa::path(
    post,
    path = "/v1/schedules",
    tag = "schedules",
    security(("bearer" = [])),
    request_body = CreateScheduleRequest,
    responses(
        (status = 201, description = "Schedule created", body = ScheduleResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Repository or workflow not found", body = ProblemDetails),
        (status = 409, description = "Name already exists, workflow archived, or tenant cap reached", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_schedule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<CreateScheduleRequest>,
) -> Result<Response, ApiError> {
    // Check role before input validation so non-admins always receive 403.
    auth.require_admin("creating schedules")?;
    let spec = body.into_domain()?;
    let created = state.schedules().create(&auth, &spec).await?;
    Ok((StatusCode::CREATED, Json(ScheduleResponse::from(created))).into_response())
}

/// List active schedules in the tenant.
#[utoipa::path(
    get,
    path = "/v1/schedules",
    tag = "schedules",
    security(("bearer" = [])),
    params(ListSchedulesQuery),
    responses(
        (status = 200, description = "Schedules list", body = ScheduleListResponse),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_schedules(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListSchedulesQuery>,
) -> Result<Json<ScheduleListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT)?;
    let after = decode_schedule_cursor(query.cursor.as_deref())?;
    let (schedules, next_cursor) = keyset_page(
        state
            .schedules()
            .list(
                &auth,
                query.repository_id.map(RepositoryId::from_uuid),
                limit + 1,
                after,
            )
            .await?,
        limit,
        encode_schedule_cursor,
    );
    Ok(Json(ScheduleListResponse {
        schedules: schedules.into_iter().map(ScheduleResponse::from).collect(),
        next_cursor,
    }))
}

/// Fetch a single schedule by UUID.
#[utoipa::path(
    get,
    path = "/v1/schedules/{schedule_id}",
    tag = "schedules",
    security(("bearer" = [])),
    params(("schedule_id" = Uuid, Path, description = "Schedule UUID")),
    responses(
        (status = 200, description = "Schedule", body = ScheduleResponse),
        (status = 404, description = "Schedule not found", body = ProblemDetails),
    )
)]
pub async fn get_schedule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(schedule_id): ApiPath<Uuid>,
) -> Result<Json<ScheduleResponse>, ApiError> {
    let id = ScheduleId::from_uuid(schedule_id);
    let schedule = state.schedules().get(&auth, id).await?;
    let firings = state
        .schedules()
        .list_firings(&auth, id, MAX_RECENT_SCHEDULE_FIRINGS)
        .await?;
    Ok(Json(
        ScheduleResponse::from(schedule).with_recent_firings(firings),
    ))
}

/// Update an schedule's settings (tenant admin only).
#[utoipa::path(
    patch,
    path = "/v1/schedules/{schedule_id}",
    tag = "schedules",
    security(("bearer" = [])),
    params(("schedule_id" = Uuid, Path, description = "Schedule UUID")),
    request_body = UpdateScheduleRequest,
    responses(
        (status = 200, description = "Updated schedule", body = ScheduleResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Schedule or workflow not found", body = ProblemDetails),
        (status = 409, description = "Name already exists or workflow archived", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn update_schedule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(schedule_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateScheduleRequest>,
) -> Result<Json<ScheduleResponse>, ApiError> {
    auth.require_admin("updating schedules")?;
    let patch = body.into_patch()?;
    let updated = state
        .schedules()
        .update(&auth, ScheduleId::from_uuid(schedule_id), &patch)
        .await?;
    Ok(Json(updated.into()))
}

/// Archive an schedule (tenant admin only).
#[utoipa::path(
    delete,
    path = "/v1/schedules/{schedule_id}",
    tag = "schedules",
    security(("bearer" = [])),
    params(("schedule_id" = Uuid, Path, description = "Schedule UUID")),
    responses(
        (status = 204, description = "Schedule archived"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Schedule not found", body = ProblemDetails),
    )
)]
pub async fn delete_schedule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(schedule_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .schedules()
        .delete(&auth, ScheduleId::from_uuid(schedule_id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
