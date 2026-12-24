//! Run detail page (`/ui/runs/{id}`), artifact preview/download, and the
//! approval decision form post.

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, ArtifactId, IdempotencyKey, RunId};
use factory_core::model::{ApprovalDecision, ApprovalRequest, ApprovalStatus};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{
    MAX_COMMENT_BYTES, MAX_UI_EVENTS, SanitizedHtml, fmt_ts, internal_error, render_html,
    require_csrf,
};
use super::rows::{EventRow, StepRow, TaskRow};
use super::runs::load_run_events;
use super::task_logs::{MAX_UI_ARTIFACT_PREVIEW_BYTES, build_artifact_preview};
use super::workflow::Pipeline;
use crate::WebState;
use crate::auth::CsrfToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArtifactQuery {
    download: Option<String>,
}

#[derive(Template)]
#[template(path = "artifact.html")]
struct ArtifactTemplate {
    run_id: String,
    artifact_id: String,
    logical_path: String,
    content_type: String,
    sha256: String,
    size_bytes: usize,
    size_label: String,
    truncated: bool,
    markdown: Option<SanitizedHtml>,
    text: Option<String>,
}

#[derive(Template)]
#[template(path = "run.html")]
struct RunTemplate {
    csrf_token: String,
    line: Pipeline,
    cost_usd: String,
    created: String,
    transitions_count: u32,
    repo_url: String,
    base_commit_sha: String,
    plan_html: Option<SanitizedHtml>,
    plan_truncated: bool,
    plan_artifact_id: Option<String>,
    approval_id: String,
    approval_status: Option<ApprovalStatus>,
    approval_plan_sha256: String,
    steps: Vec<StepRow>,
    events: Vec<EventRow>,
}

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

/// Loads and renders the approval-bound plan artifact, if any.
async fn load_plan_render(
    state: &WebState,
    auth: &AuthContext,
    id: RunId,
    approval: Option<&ApprovalRequest>,
) -> (
    Option<SanitizedHtml>,
    bool,
    Option<String>,
    Option<ApprovalStatus>,
    String,
) {
    match approval {
        Some(req) => {
            let artifact_id = req.binding.plan_artifact_id;
            let (html, truncated) = match state
                .api
                .artifact_store
                .get_artifact(auth, artifact_id)
                .await
            {
                Ok(art) => {
                    let body = art.body;
                    match tokio::task::spawn_blocking(move || render_bounded_plan_markdown(&body))
                        .await
                    {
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
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        run_id = %id,
                        artifact_id = %artifact_id,
                        error = %err,
                        "failed to load plan artifact for run detail"
                    );
                    (None, false)
                }
            };
            (
                html,
                truncated,
                Some(artifact_id.to_string()),
                Some(req.status),
                req.binding.plan_sha256.as_str().to_owned(),
            )
        }
        None => (None, false, None, None, String::new()),
    }
}

/// # Errors
///
/// Returns the store-derived `ApiError` when loading the run, its tasks,
/// its latest approval, or its events fails.
pub async fn run_detail(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(run_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let id = RunId::from_uuid(run_id);
    let run = state
        .api
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let tasks = state
        .api
        .run_store
        .list_tasks(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let approval = state
        .api
        .run_store
        .get_latest_approval(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let events = load_run_events(&state, &auth, id).await?;
    let artifacts = state
        .api
        .artifact_store
        .list_artifact_summaries(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;

    let (plan_html, plan_truncated, plan_artifact_id, approval_status, approval_plan_sha256) =
        load_plan_render(&state, &auth, id, approval.as_ref()).await;

    let pipeline = Pipeline::new(&run, &tasks, &events);
    let definition = match factory_dsl::parse_and_validate_existing(&run.workflow_yaml) {
        Ok(def) => Some(def),
        Err(err) => {
            tracing::debug!(
                run_id = %id,
                error = %err,
                "failed to parse run workflow_yaml for step metadata"
            );
            None
        }
    };
    let mut grouped: BTreeMap<String, Vec<TaskRow>> = BTreeMap::new();
    for task in tasks {
        let row = TaskRow::new(task, &events, &artifacts, definition.as_ref());
        grouped.entry(row.state_name.clone()).or_default().push(row);
    }
    let mut steps: Vec<StepRow> = pipeline
        .stages
        .iter()
        .map(|stage| StepRow {
            name: stage.name.clone(),
            status: stage.status.clone(),
            tasks: grouped.remove(&stage.name).unwrap_or_default(),
        })
        .collect();
    steps.extend(grouped.into_iter().filter_map(|(name, tasks)| {
        let status = tasks.first()?.status.clone();
        Some(StepRow {
            name,
            status,
            tasks,
        })
    }));

    let events_window_start = events
        .len()
        .saturating_sub(usize::try_from(MAX_UI_EVENTS).unwrap_or(usize::MAX));
    render_html(&RunTemplate {
        csrf_token: csrf.0,
        line: pipeline,
        cost_usd: run.cost_usd.to_string(),
        created: fmt_ts(run.created_at),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url,
        base_commit_sha: run.base_commit_sha.to_string(),
        plan_html,
        plan_truncated,
        plan_artifact_id,
        approval_id: approval
            .as_ref()
            .map(|req| req.id.to_string())
            .unwrap_or_default(),
        approval_status,
        approval_plan_sha256,
        steps,
        // The detail list is the recent window; the full log stays on the
        // per-run SSE stream (`/ui/runs/{id}/events`).
        events: events
            .into_iter()
            .skip(events_window_start)
            .map(|event| EventRow::from(&event))
            .collect(),
    })
}

/// Shows a sanitized artifact preview, or its raw bytes with `?download=1`.
pub(crate) async fn artifact_detail(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path((run_id, artifact_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<ArtifactQuery>,
) -> Result<Response, ApiError> {
    let expected_run = RunId::from_uuid(run_id);
    let aid = ArtifactId::from_uuid(artifact_id);
    let artifact = state.api.artifact_store.get_artifact(&auth, aid).await?;
    if artifact.run_id != expected_run {
        return Err(ApiError::not_found(format!(
            "artifact {aid} not found for run {expected_run}"
        )));
    }
    if query.download.is_some() {
        let mut response = (StatusCode::OK, artifact.body).into_response();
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
        let filename = factory_api::handlers::artifacts::sanitize_disposition_filename(
            &artifact.logical_path.as_str(),
        );
        if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
            headers.insert(header::CONTENT_DISPOSITION, val);
        }
        return Ok(response);
    }

    let logical_path = artifact.logical_path.as_str();
    let size_bytes = artifact.body.len();
    let preview = build_artifact_preview(&logical_path, &artifact.content_type, &artifact.body);
    render_html(&ArtifactTemplate {
        run_id: run_id.to_string(),
        artifact_id: artifact_id.to_string(),
        logical_path,
        content_type: artifact.content_type,
        sha256: artifact.sha256.as_str().to_owned(),
        size_bytes,
        size_label: preview.size_label,
        truncated: preview.truncated,
        markdown: preview.markdown,
        text: preview.text,
    })
}

/// # Errors
///
/// Returns an unprocessable `ApiError` when the comment exceeds the byte
/// limit, a rejection has no feedback, or the decision is neither approve
/// nor reject; an internal `ApiError` if the idempotency key cannot be
/// generated; and the store-derived `ApiError` when recording the decision
/// fails.
pub async fn decide_approval(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(run_id): Path<Uuid>,
    Form(form): Form<UiDecisionForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    let comment = form.comment.trim();
    if comment.len() > MAX_COMMENT_BYTES {
        return Err(ApiError::unprocessable("comment exceeds 4096 bytes"));
    }
    let (decision, label) = match form.decision.as_str() {
        "approve" => (
            ApprovalDecision::Approve {
                comment: (!comment.is_empty()).then(|| comment.to_owned()),
            },
            "approved",
        ),
        "reject" if !comment.is_empty() => (
            ApprovalDecision::Reject {
                feedback: comment.to_owned(),
            },
            "rejected",
        ),
        "reject" => return Err(ApiError::unprocessable("rejection feedback is required")),
        _ => {
            return Err(ApiError::unprocessable(
                "decision must be approve or reject",
            ));
        }
    };

    let key = IdempotencyKey::parse(&format!("ui-{}-{}", run_id, Uuid::new_v4()))
        .map_err(|_| internal_error("failed to generate idempotency key"))?;
    let _ = state
        .api
        .run_control
        .decide_approval_idempotent(
            &auth,
            &key,
            RunId::from_uuid(run_id),
            ApprovalId::from_uuid(form.approval_id),
            &decision,
            state.api.clock.now(),
        )
        .await
        .map_err(|e| ApiError::from_store(e, None))?;

    metrics::counter!("factory_approvals_total", "decision" => label).increment(1);
    Ok(Redirect::to(&format!("/ui/runs/{run_id}")))
}

/// Renders `plan.md` bytes as sanitized HTML bounded to
/// [`MAX_UI_ARTIFACT_PREVIEW_BYTES`], matching `artifact_detail` so large
/// plans cannot monopolize CPU or memory on every SSE `change` refresh.
fn render_bounded_plan_markdown(body: &[u8]) -> (SanitizedHtml, bool) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_bounded_plan_markdown_caps_at_preview_limit() {
        let small = b"# Small Plan\n\nAll good.";
        let (html, truncated) = render_bounded_plan_markdown(small);
        assert!(!truncated);
        assert!(html.as_str().contains("<h1>Small Plan</h1>"));

        let mut large = vec![b'a'; MAX_UI_ARTIFACT_PREVIEW_BYTES - 1];
        // Straddle the 64 KiB boundary with a 3-byte UTF-8 char (`€`).
        large.extend_from_slice("€tail-should-be-dropped".as_bytes());
        let (html, truncated) = render_bounded_plan_markdown(&large);
        assert!(truncated);
        assert!(!html.as_str().contains("tail-should-be-dropped"));
        assert!(!html.as_str().contains('\u{FFFD}'));
    }
}
