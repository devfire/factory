use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{RunId, TaskId};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{TaskLogListResponse, build_task_log_metadata};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::artifacts::sanitize_disposition_filename;
use crate::handlers::{ApiPath, ApiQuery};
use crate::openapi::{BinaryBody, TaskLogId};

const HEADER_X_TOTAL_BYTES: HeaderName = HeaderName::from_static("x-total-bytes");
const HEADER_X_OFFSET: HeaderName = HeaderName::from_static("x-offset");
const HEADER_X_NEXT_OFFSET: HeaderName = HeaderName::from_static("x-next-offset");
const HEADER_X_HAS_MORE: HeaderName = HeaderName::from_static("x-has-more");

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DownloadTaskLogQuery {
    /// Byte offset to start reading from (default `0`). When omitted alongside `limit`, the complete log is returned.
    pub offset: Option<u64>,
    /// Maximum bytes to return in this page (`1..=1048576`, defaults to `65536` when `offset` is set).
    #[param(minimum = 1, maximum = 1_048_576)]
    pub limit: Option<u64>,
}

/// List downloadable log metadata for a task without loading raw payloads.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/tasks/{task_id}/logs",
    tag = "artifacts",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("task_id" = Uuid, Path, description = "Workflow task UUID")
    ),
    responses(
        (status = 200, description = "Task log metadata list", body = TaskLogListResponse),
        (status = 404, description = "Run or task not found", body = ProblemDetails),
    )
)]
pub async fn list_task_logs(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((run_id, task_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<TaskLogListResponse>, ApiError> {
    let rid = RunId::from_uuid(run_id);
    let tid = TaskId::from_uuid(task_id);
    let (task, task_artifacts) = state
        .artifacts()
        .task_log_metadata(&auth, rid, tid)
        .await?;
    let task_artifacts: Vec<_> = task_artifacts.iter().collect();

    Ok(Json(TaskLogListResponse {
        run_id,
        task_id,
        logs: build_task_log_metadata(&task, &task_artifacts),
    }))
}

/// Download a raw task log (`input`, `output`, or artifact UUID), optionally paginated by byte offset and limit.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
    tag = "artifacts",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("task_id" = Uuid, Path, description = "Workflow task UUID"),
        ("log_id" = inline(TaskLogId), Path, description = "Log identifier (`input`, `output`, or task artifact UUID)"),
        DownloadTaskLogQuery
    ),
    responses(
        (
            status = 200,
            description = "Raw task log bytes (full or paginated slice)",
            content_type = "application/octet-stream",
            body = inline(BinaryBody),
            headers(
                ("ETag" = String, description = "SHA-256 digest of the complete log payload"),
                ("X-Total-Bytes" = u64, description = "Complete byte length of the log"),
                ("X-Offset" = u64, description = "Starting byte offset of this response"),
                ("X-Next-Offset" = u64, description = "Byte offset to pass for the next page"),
                ("X-Has-More" = bool, description = "Whether additional bytes follow this page"),
                ("X-Content-Type-Options" = String, description = "Always `nosniff`"),
                ("Content-Security-Policy" = String, description = "Always `default-src 'none'; sandbox`"),
                ("Cache-Control" = String, description = "Always `private, no-store`"),
                ("Content-Disposition" = String, description = "Attachment disposition with sanitized filename")
            )
        ),
        (status = 404, description = "Run, task, or log not found", body = ProblemDetails),
        (status = 422, description = "Invalid offset or limit query parameter", body = ProblemDetails),
    )
)]
pub async fn download_task_log(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath((run_id, task_id, log_id)): ApiPath<(Uuid, Uuid, String)>,
    ApiQuery(query): ApiQuery<DownloadTaskLogQuery>,
) -> Result<Response, ApiError> {
    load_task_log_response(&state, &auth, run_id, task_id, &log_id, &query).await
}

pub async fn load_task_log_response(
    state: &ApiState,
    auth: &AuthContext,
    run_id: Uuid,
    task_id: Uuid,
    log_id: &str,
    query: &DownloadTaskLogQuery,
) -> Result<Response, ApiError> {
    let rid = RunId::from_uuid(run_id);
    let tid = TaskId::from_uuid(task_id);
    let resolved = state
        .artifacts()
        .task_log_page(auth, rid, tid, log_id, query.offset, query.limit)
        .await?;

    let total_bytes = resolved.total_bytes;
    let offset = resolved.offset;
    let body = resolved.body;
    let next_offset = offset.saturating_add(u64::try_from(body.len()).unwrap_or(u64::MAX));
    let has_more = next_offset < total_bytes;

    let filename = sanitize_disposition_filename(&resolved.filename);
    let disposition = format!("attachment; filename=\"{filename}\"");
    let etag = format!("\"{}\"", resolved.etag);

    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(val) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, val);
    }
    if let Ok(val) = HeaderValue::from_str(&total_bytes.to_string()) {
        headers.insert(HEADER_X_TOTAL_BYTES, val);
    }
    if let Ok(val) = HeaderValue::from_str(&offset.to_string()) {
        headers.insert(HEADER_X_OFFSET, val);
    }
    if let Ok(val) = HeaderValue::from_str(&next_offset.to_string()) {
        headers.insert(HEADER_X_NEXT_OFFSET, val);
    }
    headers.insert(
        HEADER_X_HAS_MORE,
        HeaderValue::from_static(if has_more { "true" } else { "false" }),
    );

    Ok(response)
}

