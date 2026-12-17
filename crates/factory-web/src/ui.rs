use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use factory_api::auth::Principal;
use factory_api::error::ApiError;
use factory_core::ids::{IdempotencyKey, RunId};
use factory_core::model::{ApprovalDecision, ApprovalStatus};
use pulldown_cmark::{Options, Parser, html};
use serde::Deserialize;
use uuid::Uuid;

use crate::WebState;

const MAX_UI_RUNS: u32 = 50;
const MAX_UI_EVENTS: u32 = 100;
const MAX_COMMENT_BYTES: usize = 4096;

/// HTML that has passed through `ammonia::clean` at render time.
/// The private inner field makes passing un-sanitized HTML to `|safe` unrepresentable.
pub struct SanitizedHtml(String);

impl SanitizedHtml {
    #[must_use]
    pub fn from_markdown(markdown: &str) -> Self {
        let mut raw = String::new();
        html::push_html(&mut raw, Parser::new_ext(markdown, Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH));
        Self(ammonia::clean(&raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

struct RunRow {
    id: String,
    display_id: String,
    workflow_name: String,
    status_label: String,
    status_class: String,
    cost_usd: String,
    created_date: String,
    created_time: String,
    search_text: String,
}
struct TaskRow { state_name: String, visit_index: u32, status: String, lease_owner: String }
struct EventRow { seq: i64, event_type: String, created_at: String }

fn status_display(status: &factory_core::model::RunStatus) -> (String, String) {
    match status {
        factory_core::model::RunStatus::Succeeded => ("Succeeded".to_owned(), "success".to_owned()),
        factory_core::model::RunStatus::Failed { .. } => ("Failed".to_owned(), "error".to_owned()),
        factory_core::model::RunStatus::TimedOut => ("Timed out".to_owned(), "error".to_owned()),
        factory_core::model::RunStatus::Cancelled => ("Cancelled".to_owned(), "error".to_owned()),
        factory_core::model::RunStatus::Pending => ("Pending".to_owned(), "running".to_owned()),
        factory_core::model::RunStatus::Running => ("Running".to_owned(), "running".to_owned()),
        factory_core::model::RunStatus::WaitingApproval { .. } => ("Waiting approval".to_owned(), "running".to_owned()),
    }
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    runs: Vec<RunRow>,
    total_runs: usize,
    success_rate: String,
    total_cost: String,
    live_label: String,
}

#[derive(Template)]
#[template(path = "run.html")]
struct RunTemplate {
    run_id: String,
    workflow_name: String,
    status_class: String,
    status_label: String,
    cost_usd: String,
    transitions_count: u32,
    repo_url: String,
    base_commit_sha: String,
    plan_html: Option<SanitizedHtml>,
    pending_approval: bool,
    approval_plan_sha256: String,
    tasks: Vec<TaskRow>,
    events: Vec<EventRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiDecisionForm {
    pub decision: String,
    #[serde(default)]
    pub comment: String,
}

fn internal_error(detail: &str) -> ApiError {
    ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        error_type: "urn:factory:error:internal",
        title: "Internal Server Error",
        detail: detail.to_owned(),
        request_id: None,
        retry_after_secs: None,
        www_authenticate_bearer: false,
    }
}

fn render_html<T: Template>(tmpl: &T) -> Result<Response, ApiError> {
    let body = tmpl.render().map_err(|_| internal_error("failed to render HTML template"))?;
    Ok((StatusCode::OK, Html(body)).into_response())
}

pub async fn index(State(state): State<WebState>) -> Result<Response, ApiError> {
    let runs = state.api.run_store.list_runs(MAX_UI_RUNS).await.map_err(|e| ApiError::from_store(e, None))?;
    let total_runs = runs.len();
    let running = runs.iter().filter(|r| r.status == factory_core::model::RunStatus::Running).count();
    let done: Vec<_> = runs.iter().filter(|r| matches!(r.status, factory_core::model::RunStatus::Succeeded | factory_core::model::RunStatus::Failed { .. } | factory_core::model::RunStatus::Cancelled | factory_core::model::RunStatus::TimedOut)).collect();
    let succeeded = done.iter().filter(|r| r.status == factory_core::model::RunStatus::Succeeded).count();
    let success_rate = if done.is_empty() { "100.0".to_owned() } else { format!("{:.1}", succeeded as f64 / done.len() as f64 * 100.0) };
    let total_cost = format!("{:.4}", runs.iter().map(|r| r.cost_usd).sum::<f64>());
    let live_label = if running == 1 { "1 agent running".to_owned() } else { format!("{running} agents running") };
    let rows = runs.into_iter().map(|r| {
        let id = r.id.to_string();
        let (status_label, status_class) = status_display(&r.status);
        RunRow {
            search_text: format!("{id} {}", r.workflow_name).to_lowercase(),
            display_id: id.chars().take(13).collect(),
            id,
            workflow_name: r.workflow_name,
            status_label,
            status_class,
            cost_usd: format!("{:.4}", r.cost_usd),
            created_date: r.created_at.format("%b %d").to_string(),
            created_time: r.created_at.format("%I:%M %p").to_string(),
        }
    }).collect();
    render_html(&IndexTemplate { runs: rows, total_runs, success_rate, total_cost, live_label })
}

pub async fn run_detail(State(state): State<WebState>, Path(run_id): Path<Uuid>) -> Result<Response, ApiError> {
    let id = RunId::from_uuid(run_id);
    let run = state.api.run_store.get_run(id).await.map_err(|e| ApiError::from_store(e, None))?;
    let tasks = state.api.run_store.list_tasks(id).await.map_err(|e| ApiError::from_store(e, None))?;
    let approval = state.api.run_store.get_latest_approval(id).await.map_err(|e| ApiError::from_store(e, None))?;
    let events = state.api.run_store.list_events(id, 0, MAX_UI_EVENTS).await.map_err(|e| ApiError::from_store(e, None))?;

    let (plan_html, pending_approval, approval_plan_sha256) = match approval {
        Some(ref req) => {
            let html = match state.api.artifact_store.get_artifact(req.binding.plan_artifact_id).await {
                Ok(art) => Some(SanitizedHtml::from_markdown(&String::from_utf8_lossy(&art.body))),
                Err(_) => None,
            };
            (html, req.status == ApprovalStatus::Pending, req.binding.plan_sha256.as_str().to_owned())
        }
        None => (None, false, String::new()),
    };

    let (status_label, status_class) = status_display(&run.status);
    render_html(&RunTemplate {
        run_id: run.id.to_string(),
        workflow_name: run.workflow_name,
        status_label,
        status_class,
        cost_usd: format!("{:.4}", run.cost_usd),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url,
        base_commit_sha: run.base_commit_sha,
        plan_html,
        pending_approval,
        approval_plan_sha256,
        tasks: tasks.into_iter().map(|t| TaskRow {
            state_name: t.state_name.to_string(),
            visit_index: t.visit_index,
            status: t.status.as_db_str().to_owned(),
            lease_owner: t.lease_owner.map_or_else(String::new, |w| w.to_string()),
        }).collect(),
        events: events.into_iter().map(|e| EventRow {
            seq: e.seq,
            event_type: e.event_type,
            created_at: e.created_at.to_rfc3339(),
        }).collect(),
    })
}

pub async fn decide_approval(
    State(state): State<WebState>,
    Extension(principal): Extension<Principal>,
    Path(run_id): Path<Uuid>,
    Form(form): Form<UiDecisionForm>,
) -> Result<Redirect, ApiError> {
    let comment = form.comment.trim();
    if comment.len() > MAX_COMMENT_BYTES {
        return Err(ApiError::unprocessable("comment exceeds 4096 bytes"));
    }
    let (decision, label) = match form.decision.as_str() {
        "approve" => (ApprovalDecision::Approve { comment: (!comment.is_empty()).then(|| comment.to_owned()) }, "approved"),
        "reject" if !comment.is_empty() => (ApprovalDecision::Reject { feedback: comment.to_owned() }, "rejected"),
        "reject" => return Err(ApiError::unprocessable("rejection feedback is required")),
        _ => return Err(ApiError::unprocessable("decision must be approve or reject")),
    };

    let key = IdempotencyKey::parse(&format!("ui-{}-{}", run_id, Uuid::new_v4()))
        .map_err(|_| internal_error("failed to generate idempotency key"))?;
    let _ = state.api.run_store
        .decide_approval_idempotent(&key, RunId::from_uuid(run_id), principal.as_str(), &decision, state.api.clock.now())
        .await
        .map_err(|e| ApiError::from_store(e, None))?;

    metrics::counter!("factory_approvals_total", "decision" => label).increment(1);
    Ok(Redirect::to(&format!("/ui/runs/{run_id}")))
}

