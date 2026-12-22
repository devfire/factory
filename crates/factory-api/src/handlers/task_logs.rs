use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{ArtifactId, RunId, TaskId};
use factory_core::model::WorkflowTask;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    DEFAULT_TASK_LOG_LIMIT_BYTES, MAX_TASK_LOG_LIMIT_BYTES, TaskLogListResponse,
    build_task_log_metadata,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::artifacts::sanitize_disposition_filename;

const HEADER_X_TOTAL_BYTES: HeaderName = HeaderName::from_static("x-total-bytes");
const HEADER_X_OFFSET: HeaderName = HeaderName::from_static("x-offset");
const HEADER_X_NEXT_OFFSET: HeaderName = HeaderName::from_static("x-next-offset");
const HEADER_X_HAS_MORE: HeaderName = HeaderName::from_static("x-has-more");

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
pub struct DownloadTaskLogQuery {
    /// Byte offset to start reading from (default `0`). When omitted alongside `limit`, the complete log is returned.
    pub offset: Option<u64>,
    /// Maximum bytes to return in this page (`1..=1048576`, defaults to `65536` when `offset` is set).
    pub limit: Option<u64>,
}

/// Resolved raw log bytes and metadata before HTTP framing.
struct ResolvedTaskLog {
    filename: String,
    etag: String,
    body: Vec<u8>,
}

async fn load_task_in_run(
    state: &ApiState,
    auth: &AuthContext,
    run_id: RunId,
    task_id: TaskId,
) -> Result<WorkflowTask, ApiError> {
    // Tenant-scoped run existence check so foreign or missing runs return 404.
    let _ = state.run_store.get_run(auth, run_id).await?;
    let tasks = state.run_store.list_tasks(auth, run_id).await?;
    tasks
        .into_iter()
        .find(|t| t.id == task_id)
        .ok_or_else(|| ApiError::not_found(format!("task {task_id} not found for run {run_id}")))
}

/// List downloadable log metadata for a task without loading raw payloads.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the run or task is not found in the caller's tenant,
/// or with the store-mapped status if storage lookups fail.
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
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Run or task not found", body = ProblemDetails),
    )
)]
pub async fn list_task_logs(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((run_id, task_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<TaskLogListResponse>, ApiError> {
    let rid = RunId::from_uuid(run_id);
    let tid = TaskId::from_uuid(task_id);
    let task = load_task_in_run(&state, &auth, rid, tid).await?;
    let summaries = state
        .artifact_store
        .list_artifact_summaries(&auth, rid)
        .await?;
    let task_artifacts: Vec<_> = summaries.iter().filter(|a| a.task_id == tid).collect();

    Ok(Json(TaskLogListResponse {
        run_id,
        task_id,
        logs: build_task_log_metadata(&task, &task_artifacts),
    }))
}

/// Download a raw task log (`input`, `output`, or artifact UUID), optionally paginated by byte offset and limit.
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if `limit` is outside `1..=1048576`, `404` if the run,
/// task, or log does not exist in the caller's tenant, or the store-mapped status on storage failure.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
    tag = "artifacts",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("task_id" = Uuid, Path, description = "Workflow task UUID"),
        ("log_id" = String, Path, description = "Log identifier (`input`, `output`, or task artifact UUID)"),
        DownloadTaskLogQuery
    ),
    responses(
        (
            status = 200,
            description = "Raw task log bytes (full or paginated slice)",
            content_type = "application/octet-stream",
            body = Vec<u8>,
            headers(
                ("ETag" = String, description = "SHA-256 digest of the complete log payload"),
                ("X-Total-Bytes" = u64, description = "Complete byte length of the log"),
                ("X-Offset" = u64, description = "Starting byte offset of this response"),
                ("X-Next-Offset" = u64, description = "Byte offset to pass for the next page"),
                ("X-Has-More" = bool, description = "Whether additional bytes follow this page"),
                ("X-Content-Type-Options" = String, description = "Always `nosniff`"),
                ("Content-Disposition" = String, description = "Attachment disposition with sanitized filename")
            )
        ),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Run, task, or log not found", body = ProblemDetails),
        (status = 422, description = "Invalid offset or limit query parameter", body = ProblemDetails),
    )
)]
pub async fn download_task_log(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path((run_id, task_id, log_id)): Path<(Uuid, Uuid, String)>,
    Query(query): Query<DownloadTaskLogQuery>,
) -> Result<Response, ApiError> {
    load_task_log_response(&state, &auth, run_id, task_id, &log_id, &query).await
}

/// Shared tenant-authorized task log download implementation reused by both `/v1/*` and `/ui/*`.
///
/// # Errors
///
/// Returns [`ApiError`] with `422` for invalid pagination parameters, `404` when the run,
/// task, or log is missing or belongs to another tenant/run/task, or the store-mapped status.
pub async fn load_task_log_response(
    state: &ApiState,
    auth: &AuthContext,
    run_id: Uuid,
    task_id: Uuid,
    log_id: &str,
    query: &DownloadTaskLogQuery,
) -> Result<Response, ApiError> {
    let page = validate_page(query)?;
    let rid = RunId::from_uuid(run_id);
    let tid = TaskId::from_uuid(task_id);
    let resolved = resolve_task_log(state, auth, rid, tid, log_id).await?;

    let total_bytes = u64::try_from(resolved.body.len()).unwrap_or(u64::MAX);
    let (offset, body, next_offset, has_more) = match page {
        None => (0_u64, resolved.body, total_bytes, false),
        Some((offset, limit)) => {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(resolved.body.len());
            let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
            let end = start.saturating_add(limit_usize).min(resolved.body.len());
            let slice = resolved.body.get(start..end).unwrap_or_default().to_vec();
            let next = u64::try_from(end).unwrap_or(total_bytes);
            let more = end < resolved.body.len();
            (
                u64::try_from(start).unwrap_or(total_bytes),
                slice,
                next,
                more,
            )
        }
    };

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

fn validate_page(query: &DownloadTaskLogQuery) -> Result<Option<(u64, u64)>, ApiError> {
    if query.offset.is_none() && query.limit.is_none() {
        return Ok(None);
    }
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(DEFAULT_TASK_LOG_LIMIT_BYTES);
    if !(1..=MAX_TASK_LOG_LIMIT_BYTES).contains(&limit) {
        return Err(ApiError::unprocessable(format!(
            "limit must be in 1..={MAX_TASK_LOG_LIMIT_BYTES}"
        )));
    }
    Ok(Some((offset, limit)))
}

async fn resolve_task_log(
    state: &ApiState,
    auth: &AuthContext,
    run_id: RunId,
    task_id: TaskId,
    log_id: &str,
) -> Result<ResolvedTaskLog, ApiError> {
    let task = load_task_in_run(state, auth, run_id, task_id).await?;
    match log_id {
        "input" => serialize_json_log(
            &format!("{}-{}-input.json", task.state_name, task.id),
            &task.input_json,
        ),
        "output" => {
            let output = task.output_json.as_ref().ok_or_else(|| {
                ApiError::not_found(format!("output log not recorded for task {task_id}"))
            })?;
            serialize_json_log(
                &format!("{}-{}-output.json", task.state_name, task.id),
                output,
            )
        }
        other => {
            let artifact_uuid = Uuid::parse_str(other).map_err(|_| {
                ApiError::not_found(format!("log `{other}` not found for task {task_id}"))
            })?;
            let aid = ArtifactId::from_uuid(artifact_uuid);
            let artifact = state.artifact_store.get_artifact(auth, aid).await?;
            if artifact.run_id != run_id || artifact.task_id != task_id {
                return Err(ApiError::not_found(format!(
                    "log {aid} not found for task {task_id} in run {run_id}"
                )));
            }
            Ok(ResolvedTaskLog {
                filename: artifact.logical_path.as_str(),
                etag: artifact.sha256.as_str().to_owned(),
                body: artifact.body,
            })
        }
    }
}

fn serialize_json_log(
    filename: &str,
    value: &serde_json::Value,
) -> Result<ResolvedTaskLog, ApiError> {
    let body = serde_json::to_vec(value).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "urn:factory:error:internal",
            "Internal Server Error",
            "failed to serialize task JSON log",
        )
    })?;
    let digest = Sha256::digest(&body);
    Ok(ResolvedTaskLog {
        filename: filename.to_owned(),
        etag: hex::encode(digest),
        body,
    })
}
