//! Run detail page (`/ui/runs/{id}`), artifact preview/download, and the
//! approval decision form post.

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::response::{Redirect, Response};
use factory_api::error::ApiError;
use factory_api::handlers::artifacts::raw_artifact_response;
use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, ArtifactId, IdempotencyKey, RunId};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactSummary, RunEvent, RunStatus,
    TaskAttempt, WorkflowRun, WorkflowTask,
};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{
    SanitizedHtml, TenantSwitcher, fmt_ts, https_url, internal_error, render_html, require_csrf,
    tenant_switcher,
};
use super::rows::{StepRow, TaskRow};
use super::run_timeline::{TimelineRow, TimelineSources, hidden_events, timeline};
use super::run_trace::{self, TraceView};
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

/// The run page's plan panel; all empty when there is no plan to show.
/// `unavailable` is distinct from "no plan": a store failure must not
/// render as if the run never had one, least of all beside Approve.
#[derive(Default)]
struct PlanView {
    html: Option<SanitizedHtml>,
    truncated: bool,
    artifact_id: Option<String>,
    unavailable: bool,
}

/// Loads and renders the run's plan artifact, if any.
async fn load_plan_render(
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
struct WorkflowView {
    sha256: String,
    revision: Option<u32>,
    effective_commands: Vec<String>,
    yaml: String,
}

fn workflow_review_view(id: RunId, run: &WorkflowRun) -> WorkflowView {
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

/// Deterministic idempotency key for one approval decision from the UI.
///
/// The store scopes the key by tenant, user and run and fingerprints the
/// full decision, so the same form submitted twice replays the first
/// decision, while approve vs. reject (or a different approval) is a new key.
fn ui_decision_idempotency_key(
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiCancelForm {
    #[serde(default)]
    pub csrf_token: String,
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
    fn ui_decision_key_replays_same_decision_only() {
        let approval = ApprovalId::new();
        let approve = ApprovalDecision::Approve { comment: None };
        let first = ui_decision_idempotency_key(approval, &approve).unwrap();
        let replay = ui_decision_idempotency_key(approval, &approve).unwrap();
        assert_eq!(first.as_str(), replay.as_str());
        let reject = ApprovalDecision::Reject {
            feedback: String::new(),
        };
        assert_ne!(
            first.as_str(),
            ui_decision_idempotency_key(approval, &reject)
                .unwrap()
                .as_str()
        );
    }

    /// A plan that could not be loaded must be named as such and must
    /// keep the Approve form off the page: "no plan" is a state the
    /// reviewer can judge; a load failure is not (#474).
    #[test]
    fn run_page_with_unavailable_plan_hides_the_approve_form() {
        use factory_core::ids::{CommitSha, Sha256Hex};
        use factory_core::model::{CostUsd, RunLimits};

        let now = chrono::Utc::now();
        let run = WorkflowRun {
            id: RunId::new(),
            tenant_id: uuid::Uuid::new_v4(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "two-step".to_owned(),
            workflow_yaml: String::new(),
            workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository_id: None,
            environment: std::collections::BTreeMap::new(),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            origin: None,
            change_request_url: None,
            base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
            prompt: "test".to_owned(),
            verify_command: vec![],
            status: RunStatus::WaitingApproval {
                approval_id: ApprovalId::new(),
            },
            limits: RunLimits::default(),
            transitions_count: 1,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let html = RunTemplate {
            csrf_token: String::new(),
            tenant_switcher: TenantSwitcher {
                current_slug: "t".to_owned(),
                tenants: Vec::new(),
            },
            line: Pipeline::new(&run, &[], &[]),
            failure_error_code: String::new(),
            failure_message: String::new(),
            cost_usd: run.cost_usd.to_string(),
            created: String::new(),
            transitions_count: run.transitions_count,
            repo_url: run.repo_url.clone(),
            change_request_url: None,
            base_commit_sha: run.base_commit_sha.to_string(),
            plan_html: None,
            plan_truncated: false,
            plan_artifact_id: None,
            plan_unavailable: true,
            approval_id: ApprovalId::new().to_string(),
            approval_status: Some(ApprovalStatus::Pending),
            can_decide: true,
            decision_reason: String::new(),
            can_cancel: false,
            approval_plan_sha256: String::new(),
            approval_workflow_sha256: String::new(),
            approval_workflow_revision: None,
            approval_effective_commands: Vec::new(),
            approval_workflow_yaml: String::new(),
            steps: Vec::new(),
            events: Vec::new(),
            hidden_events: 0,
            trace: None,
        }
        .render()
        .unwrap();
        assert!(
            html.contains("Could not load the plan for this run")
                && html.contains("approval is disabled"),
            "unavailable plan must be named and must disable approval"
        );
        assert!(
            !html.contains(r#"name="decision""#),
            "no Approve/Reject form may render without a plan"
        );
    }

    /// A truncated plan preview must link to the full bytes (`?download=1`),
    /// not to the same bounded preview page the reviewer is already on (#486).
    #[test]
    fn truncated_plan_links_to_full_download() {
        use factory_core::ids::{CommitSha, Sha256Hex};
        use factory_core::model::{CostUsd, RunLimits};

        let now = chrono::Utc::now();
        let run = WorkflowRun {
            id: RunId::new(),
            tenant_id: uuid::Uuid::new_v4(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "two-step".to_owned(),
            workflow_yaml: String::new(),
            workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository_id: None,
            environment: std::collections::BTreeMap::new(),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            origin: None,
            change_request_url: None,
            base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
            prompt: "test".to_owned(),
            verify_command: vec![],
            status: RunStatus::WaitingApproval {
                approval_id: ApprovalId::new(),
            },
            limits: RunLimits::default(),
            transitions_count: 1,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let artifact_id = ArtifactId::new();
        let html = RunTemplate {
            csrf_token: String::new(),
            tenant_switcher: TenantSwitcher {
                current_slug: "t".to_owned(),
                tenants: Vec::new(),
            },
            line: Pipeline::new(&run, &[], &[]),
            failure_error_code: String::new(),
            failure_message: String::new(),
            cost_usd: run.cost_usd.to_string(),
            created: String::new(),
            transitions_count: run.transitions_count,
            repo_url: run.repo_url.clone(),
            change_request_url: None,
            base_commit_sha: run.base_commit_sha.to_string(),
            plan_html: Some(SanitizedHtml::from_markdown("# Big plan")),
            plan_truncated: true,
            plan_artifact_id: Some(artifact_id.to_string()),
            plan_unavailable: false,
            approval_id: ApprovalId::new().to_string(),
            approval_status: None,
            can_decide: false,
            decision_reason: String::new(),
            can_cancel: false,
            approval_plan_sha256: String::new(),
            approval_workflow_sha256: String::new(),
            approval_workflow_revision: None,
            approval_effective_commands: Vec::new(),
            approval_workflow_yaml: String::new(),
            steps: Vec::new(),
            events: Vec::new(),
            hidden_events: 0,
            trace: None,
        }
        .render()
        .unwrap();
        assert!(
            html.contains(&format!(
                "href=\"/ui/runs/{}/artifacts/{artifact_id}?download=1\" download",
                run.id.as_uuid()
            )) && html.contains("Download full plan artifact"),
            "{html}"
        );
        assert!(!html.contains("View full plan artifact"), "{html}");
    }

    #[test]
    fn run_page_shows_failure_reason_beside_status_pill() {
        use factory_core::ids::{CommitSha, Sha256Hex};
        use factory_core::model::{CostUsd, RunLimits};

        let now = chrono::Utc::now();
        let message = "max_cost_usd exceeded ($1.10 / $1.00)";
        let run = WorkflowRun {
            id: RunId::new(),
            tenant_id: uuid::Uuid::new_v4(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "two-step".to_owned(),
            workflow_yaml: String::new(),
            workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository_id: None,
            environment: std::collections::BTreeMap::new(),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            origin: None,
            change_request_url: None,
            base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
            prompt: "test".to_owned(),
            verify_command: vec![],
            status: RunStatus::Failed {
                error_code: "BudgetExceeded".to_owned(),
                message: message.to_owned(),
            },
            limits: RunLimits::default(),
            transitions_count: 1,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let (failure_error_code, failure_message) = failure_fields(&run.status);
        let html = RunTemplate {
            csrf_token: String::new(),
            tenant_switcher: TenantSwitcher {
                current_slug: "t".to_owned(),
                tenants: Vec::new(),
            },
            line: Pipeline::new(&run, &[], &[]),
            failure_error_code,
            failure_message,
            cost_usd: run.cost_usd.to_string(),
            created: String::new(),
            transitions_count: run.transitions_count,
            repo_url: run.repo_url.clone(),
            change_request_url: https_url(Some("https://github.com/o/r/pull/42".to_owned())),
            base_commit_sha: run.base_commit_sha.to_string(),
            plan_html: None,
            plan_truncated: false,
            plan_artifact_id: None,
            plan_unavailable: false,
            approval_id: String::new(),
            approval_status: None,
            can_decide: false,
            decision_reason: String::new(),
            can_cancel: false,
            approval_plan_sha256: String::new(),
            approval_workflow_sha256: String::new(),
            approval_workflow_revision: None,
            approval_effective_commands: Vec::new(),
            approval_workflow_yaml: String::new(),
            steps: Vec::new(),
            events: Vec::new(),
            hidden_events: 0,
            trace: None,
        }
        .render()
        .unwrap();
        assert!(html.contains("BudgetExceeded"), "{html}");
        assert!(html.contains(message), "{html}");
        assert!(
            html.contains("href=\"https://github.com/o/r/pull/42\"")
                && html.contains("Open pull request"),
            "{html}"
        );
    }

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
