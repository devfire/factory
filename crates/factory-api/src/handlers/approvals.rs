use axum::Json;
use axum::extract::{Extension, State};
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::ApprovalDecision;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{ApprovalResponse, DecideApprovalApiRequest, PlanResponse};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{ApiJson, ApiPath, IdempotencyKeyHeader};

/// Fetch a run's plan as lossy UTF-8, with its latest approval if one was requested.
///
/// The plan is the artifact the latest approval is bound to. A run that never
/// requested approval returns its latest `plan.md`.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/plan",
    tag = "approvals",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID")
    ),
    responses(
        (status = 200, description = "Plan artifact and, if requested, approval metadata", body = PlanResponse),
        (status = 404, description = "Workflow run or plan not found", body = ProblemDetails),
    )
)]
pub async fn get_plan(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
) -> Result<Json<PlanResponse>, ApiError> {
    let (approval, artifact, run) = state
        .approvals()
        .plan(&auth, RunId::from_uuid(run_id))
        .await?;
    // Fail closed rather than show a plan beside a workflow revision that
    // no longer hashes to the SHA the approval binds. The snapshot is a
    // historical read path, so it is parsed leniently; a snapshot that
    // fails to parse or whose hash does not match is a server-side
    // integrity failure (500), not a caller error.
    let ctx = factory_core::dsl_exec::build_workflow_review_context_existing(&run)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(PlanResponse {
        approval: approval.map(Into::into),
        sha256: artifact.sha256.as_str().to_owned(),
        content_type: artifact.content_type,
        body_utf8: String::from_utf8_lossy(&artifact.body).into_owned(),
        workflow_sha256: ctx.workflow_sha256.as_str().to_owned(),
        workflow_revision: ctx.workflow_revision,
        workflow_yaml: ctx.workflow_yaml,
        effective_commands: ctx.effective_commands.into_iter().map(Into::into).collect(),
    }))
}

/// Approve or reject the reviewed approval gate of a workflow run.
///
/// `approval_id` names the approval whose plan was reviewed. If it is no longer the pending
/// one, the decision is refused with `409` and the current plan stays undecided.
///
/// A reviewer the run's repository excludes through its run access, or a
/// creator blocked by separation of duties, is refused with `403`.
///
/// The reviewer identity is always derived from the authenticated Bearer principal.
#[utoipa::path(
    post,
    path = "/v1/runs/{run_id}/approvals/decision",
    tag = "approvals",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key (1..=128 printable ASCII, no spaces)", min_length = 1, max_length = 128, pattern = "^[!-~]{1,128}$")
    ),
    request_body = DecideApprovalApiRequest,
    responses(
        (status = 200, description = "Approval decision recorded", body = ApprovalResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 403, description = "The caller may not decide this approval (repository run access or separation of duties)", body = ProblemDetails),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 409, description = "Approval is not pending, idempotency conflict, or request in progress", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn decide_approval(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
    ApiJson(body): ApiJson<DecideApprovalApiRequest>,
) -> Result<Json<ApprovalResponse>, ApiError> {
    let approval_id = body.approval_id();
    let approval = state
        .approvals()
        .decide(
            &auth,
            &key,
            RunId::from_uuid(run_id),
            approval_id,
            ApprovalDecision::from(body),
        )
        .await?;

    Ok(Json(approval.into()))
}
