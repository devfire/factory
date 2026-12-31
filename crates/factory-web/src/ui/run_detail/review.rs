//! Plan artifact rendering and bound-workflow review context for the run
//! detail page.

use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::{ApprovalRequest, WorkflowRun};

use super::super::common::SanitizedHtml;
use super::super::task_logs::MAX_UI_ARTIFACT_PREVIEW_BYTES;
use crate::WebState;

/// The run page's plan panel; all empty when there is no plan to show.
/// `unavailable` is distinct from "no plan": a store failure must not
/// render as if the run never had one, least of all beside Approve.
#[derive(Default)]
pub(super) struct PlanView {
    pub(super) html: Option<SanitizedHtml>,
    pub(super) truncated: bool,
    pub(super) artifact_id: Option<String>,
    pub(super) unavailable: bool,
}

/// Loads and renders the run's plan artifact, if any.
pub(super) async fn load_plan_render(
    state: &WebState,
    auth: &AuthContext,
    id: RunId,
    approval: Option<&ApprovalRequest>,
) -> PlanView {
    let artifact = match state
        .api
        .approvals()
        .plan_artifact(auth, id, approval)
        .await
    {
        Ok(Some(artifact)) => artifact,
        Ok(None) => return PlanView::default(),
        Err(err) => {
            tracing::warn!(
                run_id = %id,
                error = %err.detail,
                "failed to load plan artifact for run detail"
            );
            return PlanView {
                unavailable: true,
                ..PlanView::default()
            };
        }
    };
    let artifact_id = artifact.id;
    let body = artifact.body;
    let (html, truncated) =
        match tokio::task::spawn_blocking(move || render_bounded_plan_markdown(&body)).await {
            Ok((rendered, truncated)) => (Some(rendered), truncated),
            Err(err) => {
                tracing::warn!(
                    run_id = %id,
                    artifact_id = %artifact_id,
                    error = %err,
                    "plan markdown render task failed"
                );
                (None, false)
            }
        };
    PlanView {
        html,
        truncated,
        artifact_id: Some(artifact_id.to_string()),
        unavailable: false,
    }
}

/// The approval panel's bound-workflow fields; empty when the run's
/// snapshotted workflow fails its bound-SHA check (logged, plan still shown).
#[derive(Default)]
pub(super) struct WorkflowView {
    pub(super) sha256: String,
    pub(super) revision: Option<u32>,
    pub(super) effective_commands: Vec<String>,
    pub(super) yaml: String,
}

pub(super) fn workflow_review_view(id: RunId, run: &WorkflowRun) -> WorkflowView {
    let ctx = match factory_core::dsl_exec::build_workflow_review_context(run) {
        Ok(ctx) => ctx,
        Err(err) => {
            tracing::warn!(
                run_id = %id,
                error = %err,
                "failed to build workflow review context for run detail"
            );
            return WorkflowView::default();
        }
    };
    WorkflowView {
        sha256: ctx.workflow_sha256.as_str().to_owned(),
        revision: ctx.workflow_revision,
        effective_commands: ctx
            .effective_commands
            .iter()
            .map(|cmd| {
                format!(
                    "{}: argv={} env={}",
                    cmd.state_name,
                    serde_json::to_string(&cmd.argv).unwrap_or_else(|_| "[]".to_owned()),
                    serde_json::to_string(&cmd.env).unwrap_or_else(|_| "{}".to_owned()),
                )
            })
            .collect(),
        yaml: ctx.workflow_yaml,
    }
}

/// Renders `plan.md` bytes as sanitized HTML bounded to
/// [`MAX_UI_ARTIFACT_PREVIEW_BYTES`], matching `artifact_detail` so large
/// plans cannot monopolize CPU or memory on every SSE `change` refresh.
pub(super) fn render_bounded_plan_markdown(body: &[u8]) -> (SanitizedHtml, bool) {
    let truncated = body.len() > MAX_UI_ARTIFACT_PREVIEW_BYTES;
    let slice = body
        .get(..body.len().min(MAX_UI_ARTIFACT_PREVIEW_BYTES))
        .unwrap_or_default();
    let prefix = if truncated {
        match std::str::from_utf8(slice) {
            Ok(valid) => std::borrow::Cow::Borrowed(valid),
            Err(err) => {
                // Avoid splitting a valid multibyte UTF-8 sequence at the cap
                // boundary; fall back to lossy conversion for truly non-UTF-8 bytes.
                if err.error_len().is_none() && err.valid_up_to() > 0 {
                    String::from_utf8_lossy(slice.get(..err.valid_up_to()).unwrap_or_default())
                } else {
                    String::from_utf8_lossy(slice)
                }
            }
        }
    } else {
        String::from_utf8_lossy(slice)
    };
    (SanitizedHtml::from_markdown(&prefix), truncated)
}
