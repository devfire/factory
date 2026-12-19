use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::ApiState;
use crate::dto::HealthResponse;
use crate::error::{ApiError, ProblemDetails, RequestId};

const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Generated `OpenAPI` YAML served at `GET /openapi.yaml`.
#[derive(Debug, Clone)]
pub struct OpenApiYaml(pub Arc<String>);

/// Generated `OpenAPI` JSON served at `GET /openapi.json`.
#[derive(Debug, Clone)]
pub struct OpenApiJson(pub Arc<String>);

/// Dependency-free liveness probe (`GET /healthz`).
#[utoipa::path(get, path = "/healthz", tag = "health", responses((status = 200, description = "Liveness ok", body = HealthResponse)))]
pub async fn healthz() -> (StatusCode, Json<HealthResponse>) {
    (StatusCode::OK, Json(HealthResponse { status: "ok".to_owned() }))
}

/// Readiness probe (`GET /readyz`).
#[utoipa::path(get, path = "/readyz", tag = "health", responses((status = 200, description = "Ready", body = HealthResponse), (status = 503, description = "Draining or storage not ready", body = ProblemDetails)))]
pub async fn readyz(
    State(state): State<ApiState>,
    request_id: Option<Extension<RequestId>>,
) -> Response {
    let req_id = request_id.map(|Extension(RequestId(id))| id);
    if state.draining.load(Ordering::Acquire) {
        return ApiError::service_unavailable("server is draining")
            .with_request_id(req_id)
            .into_response();
    }
    match tokio::time::timeout(READINESS_PROBE_TIMEOUT, state.readiness.check_ready()).await {
        Ok(Ok(())) => (StatusCode::OK, Json(HealthResponse { status: "ready".to_owned() })).into_response(),
        Ok(Err(_)) => ApiError::service_unavailable("storage dependency not ready")
            .with_request_id(req_id)
            .into_response(),
        Err(_) => ApiError::service_unavailable("readiness check timed out")
            .with_request_id(req_id)
            .into_response(),
    }
}

/// Serves the generated `OpenAPI` 3.1.0 specification as YAML.
#[utoipa::path(get, path = "/openapi.yaml", tag = "health", responses((status = 200, description = "OpenAPI YAML specification")))]
pub async fn openapi_yaml(Extension(yaml): Extension<OpenApiYaml>) -> Response {
    let mut response = (StatusCode::OK, (*yaml.0).clone()).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/yaml; charset=utf-8"));
    response
}

/// Serves the generated `OpenAPI` 3.1.0 specification as JSON.
#[utoipa::path(get, path = "/openapi.json", tag = "health", responses((status = 200, description = "OpenAPI JSON specification")))]
pub async fn openapi_json(Extension(json): Extension<OpenApiJson>) -> Response {
    let mut response = (StatusCode::OK, (*json.0).clone()).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    response
}
