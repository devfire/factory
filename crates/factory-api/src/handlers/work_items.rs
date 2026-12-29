//! `/v1/work-items` endpoints for the prioritised work backlog.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{RepositoryId, WorkItemId, WorkflowId};
use factory_core::intake::{EnqueueOutcome, WorkItemFilter, WorkItemStatus, WorkPriority};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateWorkItemRequest, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT, UpdateWorkItemRequest,
    WorkItemListResponse, WorkItemResponse, WorkPriorityDto, validate_ceiling,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, IdempotencyKeyHeader, decode_work_item_cursor,
    encode_work_item_cursor, keyset_page, validate_limit,
};
use crate::services::work_items::ManualWorkItemInput;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListWorkItemsQuery {
    /// Filter by current work item status, comma-separated for several.
    pub status: Option<String>,
    /// Filter by registered repository UUID.
    pub repository_id: Option<Uuid>,
    /// Filter by priority tier.
    pub priority: Option<WorkPriorityDto>,
    /// Maximum number of work items to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    pub cursor: Option<String>,
}

/// Enqueue a new work item into the prioritised backlog.
///
/// Requires an `Idempotency-Key` header. When `external_dedup_key` is set it
/// is the deduplication key; otherwise the idempotency key is. The key is
/// scoped per repository among active work items (not per principal): when
/// it matches an already-active work item on the same repository, returns
/// `200 OK` with that existing active item instead of creating a duplicate.
/// Once that item finishes, the key may be reused for a new item (#317 §6).
#[utoipa::path(
    post,
    path = "/v1/work-items",
    tag = "work-items",
    security(("bearer" = [])),
    params(
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key, scoped per repository among active work items (1..=128 printable ASCII, no spaces)", min_length = 1, max_length = 128, pattern = "^[!-~]{1,128}$"),
    ),
    request_body = CreateWorkItemRequest,
    responses(
        (status = 201, description = "Work item enqueued", body = WorkItemResponse),
        (status = 200, description = "Deduplicated against an existing active work item", body = WorkItemResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 403, description = "Not permitted to enqueue work on this repository", body = ProblemDetails),
        (status = 404, description = "Repository or workflow not found", body = ProblemDetails),
        (status = 409, description = "Workflow archived or tenant active backlog cap reached", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_work_item(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    IdempotencyKeyHeader(idempotency_key): IdempotencyKeyHeader,
    ApiJson(body): ApiJson<CreateWorkItemRequest>,
) -> Result<Response, ApiError> {
    let limits = body
        .limits
        .as_ref()
        .map(validate_ceiling)
        .transpose()?
        .unwrap_or_default();
    let input = ManualWorkItemInput {
        repository_id: RepositoryId::from_uuid(body.repository_id),
        title: body.title,
        body: body.body,
        prompt: body.prompt,
        target_ref: body.target_ref,
        workflow_id: WorkflowId::from_uuid(body.workflow_id),
        verify_command: body.verify_command,
        limits,
        priority: body.priority.into(),
        external_dedup_key: body.external_dedup_key,
        idempotency_key,
    };
    let outcome = state.work_items().submit_manual(&auth, input).await?;
    match outcome {
        EnqueueOutcome::Enqueued(item) => {
            Ok((StatusCode::CREATED, Json(WorkItemResponse::from(*item))).into_response())
        }
        EnqueueOutcome::Deduplicated(existing_id) => {
            let existing = state.work_items().get(&auth, existing_id).await?;
            Ok((StatusCode::OK, Json(WorkItemResponse::from(existing))).into_response())
        }
        EnqueueOutcome::BacklogFull => Err(ApiError::conflict(
            "urn:factory:error:work-item-conflict",
            "Work Item Conflict",
            "tenant reached max active work items",
        )),
    }
}

/// The store filter named by list and stream query parameters.
pub(crate) fn work_item_filter(
    status: Option<&str>,
    repository_id: Option<Uuid>,
    priority: Option<WorkPriorityDto>,
    limit: u32,
    after: Option<factory_core::intake::WorkItemListCursor>,
) -> Result<WorkItemFilter, ApiError> {
    let statuses = match status {
        None => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(WorkItemStatus::parse)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ApiError::unprocessable("invalid status filter"))?,
    };
    Ok(WorkItemFilter {
        statuses,
        repository_id: repository_id.map(RepositoryId::from_uuid),
        priority: priority.map(WorkPriority::from),
        limit,
        after,
    })
}

/// List work items in the active tenant's backlog, ordered by priority and age.
#[utoipa::path(
    get,
    path = "/v1/work-items",
    tag = "work-items",
    security(("bearer" = [])),
    params(ListWorkItemsQuery),
    responses(
        (status = 200, description = "Work items list", body = WorkItemListResponse),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_work_items(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListWorkItemsQuery>,
) -> Result<Json<WorkItemListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT)?;
    let after = decode_work_item_cursor(query.cursor.as_deref())?;
    let filter = work_item_filter(
        query.status.as_deref(),
        query.repository_id,
        query.priority,
        limit + 1,
        after,
    )?;
    let (items, next_cursor) = keyset_page(
        state.work_items().list(&auth, &filter).await?,
        limit,
        encode_work_item_cursor,
    );
    Ok(Json(WorkItemListResponse {
        work_items: items.into_iter().map(WorkItemResponse::from).collect(),
        next_cursor,
    }))
}

/// Fetch a single work item by UUID.
#[utoipa::path(
    get,
    path = "/v1/work-items/{work_item_id}",
    tag = "work-items",
    security(("bearer" = [])),
    params(("work_item_id" = Uuid, Path, description = "Work item UUID")),
    responses(
        (status = 200, description = "Work item", body = WorkItemResponse),
        (status = 404, description = "Work item not found", body = ProblemDetails),
    )
)]
pub async fn get_work_item(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(work_item_id): ApiPath<Uuid>,
) -> Result<Json<WorkItemResponse>, ApiError> {
    let item = state
        .work_items()
        .get(&auth, WorkItemId::from_uuid(work_item_id))
        .await?;
    Ok(Json(item.into()))
}

/// Update editable fields of a work item (such as priority).
#[utoipa::path(
    patch,
    path = "/v1/work-items/{work_item_id}",
    tag = "work-items",
    security(("bearer" = [])),
    params(("work_item_id" = Uuid, Path, description = "Work item UUID")),
    request_body = UpdateWorkItemRequest,
    responses(
        (status = 200, description = "Updated work item", body = WorkItemResponse),
        (status = 403, description = "Not permitted to modify this work item", body = ProblemDetails),
        (status = 404, description = "Work item not found", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn update_work_item(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(work_item_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateWorkItemRequest>,
) -> Result<Json<WorkItemResponse>, ApiError> {
    let updated = state
        .work_items()
        .update(
            &auth,
            WorkItemId::from_uuid(work_item_id),
            &body.into_patch(),
        )
        .await?;
    Ok(Json(updated.into()))
}

/// Cancel a queued or pending-triage work item before a run starts.
#[utoipa::path(
    post,
    path = "/v1/work-items/{work_item_id}/cancel",
    tag = "work-items",
    security(("bearer" = [])),
    params(("work_item_id" = Uuid, Path, description = "Work item UUID")),
    responses(
        (status = 200, description = "Cancelled work item", body = WorkItemResponse),
        (status = 403, description = "Not permitted to cancel this work item", body = ProblemDetails),
        (status = 404, description = "Work item not found", body = ProblemDetails),
        (status = 409, description = "Work item cannot be cancelled in its current status", body = ProblemDetails),
    )
)]
pub async fn cancel_work_item(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(work_item_id): ApiPath<Uuid>,
) -> Result<Json<WorkItemResponse>, ApiError> {
    let cancelled = state
        .work_items()
        .cancel(&auth, WorkItemId::from_uuid(work_item_id))
        .await?;
    Ok(Json(cancelled.into()))
}

/// Re-enqueue a failed, timed-out, or cancelled work item.
#[utoipa::path(
    post,
    path = "/v1/work-items/{work_item_id}/retry",
    tag = "work-items",
    security(("bearer" = [])),
    params(("work_item_id" = Uuid, Path, description = "Work item UUID")),
    responses(
        (status = 200, description = "Re-enqueued work item", body = WorkItemResponse),
        (status = 403, description = "Not permitted to retry this work item", body = ProblemDetails),
        (status = 404, description = "Work item not found", body = ProblemDetails),
        (status = 409, description = "Work item is not retryable or another active item holds the same deduplication key", body = ProblemDetails),
    )
)]
pub async fn retry_work_item(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(work_item_id): ApiPath<Uuid>,
) -> Result<Json<WorkItemResponse>, ApiError> {
    let retried = state
        .work_items()
        .retry(&auth, WorkItemId::from_uuid(work_item_id))
        .await?;
    Ok(Json(retried.into()))
}
