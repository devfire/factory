use axum::Json;
use axum::extract::{Extension, Path, State};
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::ApprovalDecision;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{ApprovalResponse, DecideApprovalApiRequest, PlanResponse};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiJson, IdempotencyKeyHeader};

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
    Path(run_id): Path<Uuid>,
) -> Result<Json<PlanResponse>, ApiError> {
    let id = RunId::from_uuid(run_id);
    let _ = state.run_store.get_run(&auth, id).await?;

    let Some(approval) = state.run_store.get_latest_approval(&auth, id).await? else {
        return Err(ApiError::not_found(format!(
            "no approval request / plan found for run {id}"
        )));
    };

    let artifact = state
        .artifact_store
        .get_artifact(&auth, approval.binding.plan_artifact_id)
        .await?;

    Ok(Json(PlanResponse {
        approval: approval.into(),
        sha256: artifact.sha256.as_str().to_owned(),
        content_type: artifact.content_type,
        body_utf8: String::from_utf8_lossy(&artifact.body).into_owned(),
    }))
}

/// Approve or reject the reviewed approval gate of a workflow run.
///
/// `approval_id` names the approval whose plan was reviewed. If it is no longer the pending
/// one, the decision is refused with `409` and the current plan stays undecided.
///
/// The reviewer identity is always derived from the authenticated Bearer principal.
///
/// # Errors
///
/// Returns [`ApiError`] with `400` if the `Idempotency-Key` header is missing or invalid,
/// `422` if the decision body cannot be converted, `404` if the run is not found, or the
/// store-mapped status (including `409` when the approval is not pending or the idempotency
/// key conflicts, and `500` for storage failures) if recording the decision fails.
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
            description = "Approval is not pending, idempotency conflict, or request in progress",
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
    Path(run_id): Path<Uuid>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
    ApiJson(body): ApiJson<DecideApprovalApiRequest>,
) -> Result<Json<ApprovalResponse>, ApiError> {
    let approval_id = body.approval_id();
    let decision = ApprovalDecision::try_from(body)?;

    let id = RunId::from_uuid(run_id);
    // Existence precheck so nonexistent runs return 404 while decisions on a non-pending approval return 409.
    let _ = state.run_store.get_run(&auth, id).await?;

    let approval = state
        .run_control
        .decide_approval_idempotent(&auth, &key, id, approval_id, &decision, state.clock.now())
        .await?;

    Ok(Json(approval.into()))
}
