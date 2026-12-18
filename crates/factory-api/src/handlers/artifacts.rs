use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{ArtifactId, RunId};
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{ArtifactListResponse, ArtifactSummaryResponse};
use crate::error::{ApiError, ProblemDetails, RequestId};

/// List artifact metadata for a workflow run without loading binary bodies.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the run is not found, or with the store-mapped status
/// (including `500` for storage failures) if the run lookup or artifact listing fails.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/artifacts",
    tag = "artifacts",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID")
    ),
    responses(
        (status = 200, description = "Artifact metadata summaries", body = ArtifactListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
    )
)]
pub async fn list_artifacts(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(run_id): Path<Uuid>,
) -> Result<Json<ArtifactListResponse>, ApiError> {
    let id = RunId::from_uuid(run_id);
    let _ = state
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id.clone())))?;

    let summaries = state
        .artifact_store
        .list_artifact_summaries(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;

    Ok(Json(ArtifactListResponse {
        artifacts: summaries
            .into_iter()
            .map(ArtifactSummaryResponse::from)
            .collect(),
    }))
}

/// Download raw artifact bytes for a workflow run.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the artifact is not found or belongs to a different
/// run than the path specifies, or with the store-mapped status (including `500` for storage
/// failures) if the artifact lookup fails.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/artifacts/{artifact_id}",
    tag = "artifacts",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("artifact_id" = Uuid, Path, description = "Artifact UUID")
    ),
    responses(
        (
            status = 200,
            description = "Raw artifact payload",
            content_type = "application/octet-stream",
            body = Vec<u8>,
            headers(
                ("ETag" = String, description = "SHA-256 content digest"),
                ("X-Content-Type-Options" = String, description = "Always `nosniff`"),
                ("Content-Disposition" = String, description = "Attachment disposition with sanitized filename")
            )
        ),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Artifact not found for this run", body = ProblemDetails),
    )
)]
pub async fn download_artifact(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path((run_id, artifact_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let expected_run = RunId::from_uuid(run_id);
    let aid = ArtifactId::from_uuid(artifact_id);
    let artifact = state
        .artifact_store
        .get_artifact(&auth, aid)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id.clone())))?;

    // Enforce URL/resource consistency: artifact must belong to the requested run.
    if artifact.run_id != expected_run {
        return Err(ApiError::not_found(format!(
            "artifact {aid} not found for run {expected_run}"
        ))
        .with_request_id(Some(req_id)));
    }

    // Never reflect stored content_type: serve as octet-stream (OpenAPI) so
    // a hostile artifact cannot sniff/execute as HTML/JS in the API origin.
    let content_type = HeaderValue::from_static("application/octet-stream");
    let filename = sanitize_disposition_filename(&artifact.logical_path.as_str());
    let disposition = format!("attachment; filename=\"{filename}\"");
    let etag = format!("\"{}\"", artifact.sha256.as_str());

    let mut response = (StatusCode::OK, artifact.body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(val) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, val);
    }

    Ok(response)
}

/// Extracts the final path component and strips quotes, backslashes, CR/LF, and non-ASCII/control
/// bytes so `Content-Disposition: attachment; filename="..."` cannot be injected.
pub(crate) fn sanitize_disposition_filename(logical_path: &str) -> String {
    let base = logical_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("artifact");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';' | '/'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "artifact".to_owned()
    } else {
        cleaned
    }
}
