//! Run detail page (`/ui/runs/{id}`), artifact preview/download, and the
//! approval decision form post.

mod actions;
mod review;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Extension, Path, Query, State};
use axum::response::Response;
use factory_api::error::ApiError;
use factory_api::handlers::artifacts::raw_artifact_response;
use factory_core::identity::AuthContext;
use factory_core::ids::{ArtifactId, RunId};
use factory_core::model::{
    ApprovalStatus, ArtifactSummary, RunEvent, RunStatus, TaskAttempt, WorkflowTask,
};
use serde::Deserialize;
use uuid::Uuid;

pub use actions::{UiDecisionForm, cancel_run, decide_approval};

use self::review::{load_plan_render, workflow_review_view};
use super::common::{
    SanitizedHtml, TenantSwitcher, fmt_ts, https_url, render_html, tenant_switcher,
};
use super::rows::{StepRow, TaskRow};
use super::run_timeline::{TimelineRow, TimelineSources, hidden_events, timeline};
use super::run_trace::{self, TraceView};
use super::runs::load_run_events;
use super::task_logs::build_artifact_preview;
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
#[allow(clippy::struct_excessive_bools)]
struct RunTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    line: Pipeline,
    /// A failed run's `RunStatus::Failed` fields, rendered beside the
    /// status pill so a limit stop is not just "Run failed" (#468).
    failure_error_code: String,
    failure_message: String,
    cost_usd: String,
    created: String,
    transitions_count: u32,
    repo_url: String,
    change_request_url: Option<String>,
    base_commit_sha: String,
    plan_html: Option<SanitizedHtml>,
    plan_truncated: bool,
    plan_artifact_id: Option<String>,
    /// The plan exists-or-never is unknown (store failure): the panel
    /// says so and Approve is hidden until it can be seen.
    plan_unavailable: bool,
    approval_id: String,
    approval_status: Option<ApprovalStatus>,
    can_decide: bool,
    /// Why the caller may not decide, shown instead of the decision form.
    decision_reason: String,
    can_cancel: bool,
    approval_plan_sha256: String,
    approval_workflow_sha256: String,
    approval_workflow_revision: Option<u32>,
    approval_effective_commands: Vec<String>,
    approval_workflow_yaml: String,
    steps: Vec<StepRow>,
    events: Vec<TimelineRow>,
    /// Events before the timeline window, counted so the page can say
    /// earlier events are not shown.
    hidden_events: usize,
    trace: Option<TraceView>,
}

/// A failed run's `(error_code, message)` for the banner beside the
/// status pill; empty for every other status (#468).
fn failure_fields(status: &RunStatus) -> (String, String) {
    match status {
        RunStatus::Failed {
            error_code,
            message,
        } => (error_code.clone(), message.clone()),
        RunStatus::Pending
        | RunStatus::Running
        | RunStatus::WaitingApproval { .. }
        | RunStatus::Succeeded
        | RunStatus::Cancelled
        | RunStatus::TimedOut => (String::new(), String::new()),
    }
}

/// Groups the run's tasks into pipeline stages, keeping stages without
/// recorded visits and appending any unplaced steps last.
#[allow(clippy::too_many_arguments)]
fn group_steps(
    pipeline: &Pipeline,
    tasks: &[WorkflowTask],
    attempts: &[TaskAttempt],
    events: &[RunEvent],
    artifacts: &[ArtifactSummary],
    definition: Option<&factory_dsl::WorkflowDef>,
) -> Vec<StepRow> {
    let mut grouped: BTreeMap<String, Vec<TaskRow>> = BTreeMap::new();
    for task in tasks {
        let task_attempts: Vec<_> = attempts
            .iter()
            .filter(|attempt| attempt.task_id == task.id)
            .cloned()
            .collect();
        let row = TaskRow::new(task.clone(), events, artifacts, &task_attempts, definition);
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
    steps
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
    let runs = state.api.runs();
    let run = runs.get(&auth, id).await?;
    let tasks = runs.tasks(&auth, id).await?;
    let attempts = runs.attempts(&auth, id).await?;
    let approval = runs.latest_approval(&auth, id).await?;
    let events = load_run_events(&state, &auth, id).await?;
    let artifacts = state.api.artifacts().summaries(&auth, id).await?;

    let plan = load_plan_render(&state, &auth, id, approval.as_ref()).await;
    // Same host-generated context the /v1 plan endpoint returns: the exact
    // bound workflow revision and effective commands beside the plan.
    let workflow_view = workflow_review_view(id, &run);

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
    // The detail list is the recent window; the full log stays on the
    // per-run SSE stream (`/ui/runs/{id}/events`).
    let event_rows = timeline(&TimelineSources {
        events: &events,
        tasks: &tasks,
        attempts: &attempts,
        artifacts: &artifacts,
        run_started_at: run.created_at,
    });
    let steps = group_steps(
        &pipeline,
        &tasks,
        &attempts,
        &events,
        &artifacts,
        definition.as_ref(),
    );

    // The decision is enforced by the store; the form is only shown to
    // reviewers the store would accept, including separation of duties:
    // the run's creator sees why someone else must decide (#470). A
    // query failure keeps the form visible, as before.
    let (can_decide, decision_reason) = match state.api.approvals().may_decide(&auth, id).await {
        Ok(factory_core::ports::ApprovalDecisionAccess::MayDecide) => (true, String::new()),
        Ok(factory_core::ports::ApprovalDecisionAccess::MayNot { reason }) => (false, reason),
        Err(err) => {
            tracing::warn!(
                run_id = %id,
                error = %err.detail,
                "failed to load approval decision access for run detail"
            );
            (true, String::new())
        }
    };
    // Cancellation is gated by the repository's run access alone (not
    // separation of duties): the button is only offered while the run
    // can still be cancelled and the caller passes that access.
    let can_cancel = !run.status.is_terminal()
        && match run.repository_id {
            Some(repo_id) => match state.api.repositories().get(&auth, repo_id).await {
                Ok(repository) => repository.settings.run_access.permits(&auth),
                Err(_) => true,
            },
            None => true,
        };
    let trace = run_trace::load(&state, &auth, id).await;
    let (failure_error_code, failure_message) = failure_fields(&run.status);
    let change_request_url = https_url(run.change_request_url.clone());
    render_html(&RunTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        line: pipeline,
        failure_error_code,
        failure_message,
        cost_usd: run.cost_usd.to_string(),
        created: fmt_ts(run.created_at),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url,
        change_request_url,
        base_commit_sha: run.base_commit_sha.to_string(),
        plan_html: plan.html,
        plan_truncated: plan.truncated,
        plan_artifact_id: plan.artifact_id,
        plan_unavailable: plan.unavailable,
        approval_id: approval.as_ref().map_or_default(|req| req.id.to_string()),
        approval_status: approval.as_ref().map(|req| req.status),
        can_decide,
        decision_reason,
        can_cancel,
        approval_plan_sha256: approval
            .as_ref()
            .map_or_default(|req| req.binding.plan_sha256.as_str().to_owned()),
        approval_workflow_sha256: workflow_view.sha256,
        approval_workflow_revision: workflow_view.revision,
        approval_effective_commands: workflow_view.effective_commands,
        approval_workflow_yaml: workflow_view.yaml,
        steps,
        events: event_rows,
        hidden_events: hidden_events(events.len()),
        trace,
    })
}

/// Shows a sanitized artifact preview, or its raw bytes with `?download=1`.
pub(crate) async fn artifact_detail(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path((run_id, artifact_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<ArtifactQuery>,
) -> Result<Response, ApiError> {
    let aid = ArtifactId::from_uuid(artifact_id);
    let artifact = state
        .api
        .artifacts()
        .get_for_run(&auth, RunId::from_uuid(run_id), aid)
        .await?;
    if query.download.is_some() {
        return Ok(raw_artifact_response(artifact));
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
