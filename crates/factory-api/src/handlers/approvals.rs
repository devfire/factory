use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use factory_core::ids::RunId;
use factory_core::model::ApprovalDecision;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{ApprovalResponse, DecideApprovalApiRequest, PlanResponse};
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::{ApiJson, extract_idempotency_key};
use factory_core::identity::AuthContext;

/// Fetch the latest plan approval metadata and lossy UTF-8 `plan.md` contents for a run.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the run, its latest approval, or the plan artifact is
/// not found, or with the store-mapped status (including `500` for storage failures) if a
/// run, approval, or artifact lookup fails.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/plan",
    tag = "approvals",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID")
    ),
    responses(
        (status = 200, description = "Latest plan artifact and approval metadata", body = PlanResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow run or plan approval not found", body = ProblemDetails),
    )
)]
pub async fn get_plan(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(run_id): Path<Uuid>,
) -> Result<Json<PlanResponse>, ApiError> {
    let id = RunId::from_uuid(run_id);
    let _ = state
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id.clone())))?;

    let Some(approval) = state
        .run_store
        .get_latest_approval(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id.clone())))?
    else {
        return Err(
            ApiError::not_found(format!("no approval request / plan found for run {id}"))
                .with_request_id(Some(req_id)),
        );
    };

    let artifact = state
        .artifact_store
        .get_artifact(&auth, approval.binding.plan_artifact_id)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;

    Ok(Json(PlanResponse {
        approval: approval.into(),
        sha256: artifact.sha256.as_str().to_owned(),
        content_type: artifact.content_type,
        body_utf8: String::from_utf8_lossy(&artifact.body).into_owned(),
    }))
}

/// Approve or reject the pending approval gate for a workflow run.
///
/// The reviewer identity is always derived from the authenticated Bearer principal.
///
/// # Errors
///
/// Returns [`ApiError`] with `400` if the `Idempotency-Key` header is missing or invalid,
/// `422` if the decision body cannot be converted, `404` if the run is not found, or the
/// store-mapped status (including `409` for no pending gate or an idempotency conflict and
/// `500` for storage failures) if recording the decision fails.
#[utoipa::path(
    post,
    path = "/v1/runs/{run_id}/approvals/decision",
    tag = "approvals",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key")
    ),
    request_body = DecideApprovalApiRequest,
    responses(
        (status = 200, description = "Approval decision recorded", body = ApprovalResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (
            status = 409,
            description = "No pending approval gate, idempotency conflict, or request in progress",
            body = ProblemDetails,
            headers(
                ("Retry-After" = Option<u64>, description = "Seconds to wait when an identical idempotency key is still in progress")
            )
        ),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn decide_approval(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(run_id): Path<Uuid>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DecideApprovalApiRequest>,
) -> Result<Json<ApprovalResponse>, ApiError> {
    let key = extract_idempotency_key(&headers, Some(req_id.clone()))?;
    let decision = ApprovalDecision::try_from(body).map_err(|e| {
        ApiError::unprocessable(e.to_string()).with_request_id(Some(req_id.clone()))
    })?;

    let id = RunId::from_uuid(run_id);
    // Existence precheck so nonexistent runs return 404 while existing runs without a pending gate return 409.
    let _ = state
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id.clone())))?;

    let approval = state
        .run_store
        .decide_approval_idempotent(&auth, &key, id, &decision, state.clock.now())
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;

    Ok(Json(approval.into()))
}
