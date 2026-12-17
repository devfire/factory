use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::ApiState;
use crate::dto::HealthResponse;
use crate::error::ApiError;

const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Dependency-free liveness probe (`GET /healthz`). Always returns `200 OK` while the event loop is alive.
pub async fn healthz() -> (StatusCode, Json<HealthResponse>) {
    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok".to_owned(),
        }),
    )
}

/// Readiness probe (`GET /readyz`). Returns `503 Service Unavailable` when draining or when the
/// storage readiness check fails or exceeds 2 seconds.
pub async fn readyz(State(state): State<ApiState>) -> Response {
    if state.draining.load(Ordering::Acquire) {
        return ApiError::service_unavailable("server is draining").into_response();
    }

    match tokio::time::timeout(READINESS_PROBE_TIMEOUT, state.readiness.check_ready()).await {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(HealthResponse {
                status: "ready".to_owned(),
            }),
        )
            .into_response(),
        Ok(Err(_)) => ApiError::service_unavailable("storage dependency not ready").into_response(),
        Err(_) => ApiError::service_unavailable("readiness check timed out").into_response(),
    }
}

/// Serves the generated `OpenAPI` 3.1.0 specification as YAML (`GET /openapi.yaml`).
pub async fn openapi_yaml(State(yaml): State<Arc<String>>) -> Response {
    let mut response = (StatusCode::OK, (*yaml).clone()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/yaml; charset=utf-8"),
    );
    response
}

/// Serves the generated `OpenAPI` 3.1.0 specification as JSON (`GET /openapi.json`).
pub async fn openapi_json(State(json): State<Arc<String>>) -> Response {
    let mut response = (StatusCode::OK, (*json).clone()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}
