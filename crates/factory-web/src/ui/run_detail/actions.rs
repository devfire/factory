//! Form-post actions from the run detail page: run cancellation and approval
//! decisions.

use axum::extract::{Extension, Form, Path, State};
use axum::response::Redirect;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, IdempotencyKey, RunId};
use factory_core::model::ApprovalDecision;
use serde::Deserialize;
use uuid::Uuid;

use super::super::common::{internal_error, require_csrf};
use crate::WebState;
use crate::auth::CsrfToken;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiDecisionForm {
    /// The approval rendered next to the plan the reviewer saw.
    pub approval_id: Uuid,
    pub decision: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiCancelForm {
    #[serde(default)]
    pub csrf_token: String,
}

/// Deterministic idempotency key for one approval decision from the UI.
///
/// The store scopes the key by tenant, user and run and fingerprints the
/// full decision, so the same form submitted twice replays the first
/// decision, while approve vs. reject (or a different approval) is a new key.
pub(super) fn ui_decision_idempotency_key(
    approval_id: ApprovalId,
    decision: &ApprovalDecision,
) -> Result<IdempotencyKey, ApiError> {
    let label = match decision {
        ApprovalDecision::Approve { .. } => "approve",
        ApprovalDecision::Reject { .. } => "reject",
    };
    IdempotencyKey::parse(&format!("ui-approval-{approval_id}-{label}"))
        .map_err(|_| internal_error("failed to generate idempotency key"))
}

/// Cancels the run from its detail page.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure or any error of
/// [`RunService::cancel`](factory_api::services::runs::RunService::cancel).
pub async fn cancel_run(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(run_id): Path<Uuid>,
    Form(form): Form<UiCancelForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    // An HTML form cannot carry an `Idempotency-Key`, so derive one from
    // the run: a double submit (or a retried post) replays the first
    // cancellation instead of erroring on the second.
    let key = IdempotencyKey::parse(&format!("ui-run-cancel-{run_id}"))
        .map_err(|_| internal_error("failed to generate idempotency key"))?;
    state
        .api
        .runs()
        .cancel(&auth, &key, RunId::from_uuid(run_id))
        .await?;
    Ok(Redirect::to(&format!("/ui/runs/{run_id}")))
}

/// Records the decision of the run page's approval form.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure, a `decision` other than `approve` or
/// `reject`, or any error of
/// [`ApprovalService::decide`](factory_api::services::approvals::ApprovalService::decide).
pub async fn decide_approval(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(run_id): Path<Uuid>,
    Form(form): Form<UiDecisionForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    let decision = match form.decision.as_str() {
        "approve" => ApprovalDecision::Approve {
            comment: Some(form.comment),
        },
        "reject" => ApprovalDecision::Reject {
            feedback: form.comment,
        },
        _ => {
            return Err(ApiError::unprocessable(
                "decision must be approve or reject",
            ));
        }
    };

    // An HTML form cannot carry an `Idempotency-Key`, so derive one from the
    // approval and the decision: a double submit (or a retried post) of the
    // same form replays the first decision instead of erroring on the second.
    let key = ui_decision_idempotency_key(ApprovalId::from_uuid(form.approval_id), &decision)?;
    state
        .api
        .approvals()
        .decide(
            &auth,
            &key,
            RunId::from_uuid(run_id),
            ApprovalId::from_uuid(form.approval_id),
            decision,
        )
        .await?;
    Ok(Redirect::to(&format!("/ui/runs/{run_id}")))
}
