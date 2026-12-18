use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use factory_api::auth::Principal;
use factory_api::error::ApiError;
use factory_core::ids::{IdempotencyKey, RunId, Sha256Hex};
use factory_core::model::{ApprovalDecision, ApprovalStatus, CostUsd, RunStatus, WorkflowRun};
use factory_dsl::{IdempotencyMode, NetworkPolicy, StateDef, TaskAction, WorkflowDef, WorkspaceAccess};
use pulldown_cmark::{Options, Parser, html};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::{CsrfToken, csrf_valid};
use crate::WebState;

mod workflow;
use workflow::{Pipeline, Status};

const MAX_UI_RUNS: u32 = 50;
/// `PgStore::list_runs` caps at 500; scanning that window finds every distinct
/// workflow definition the factory has loaded via a run.
const MAX_UI_WORKFLOW_RUNS: u32 = 500;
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
    status: Status,
    cost_usd: String,
    created: String,
}

impl From<WorkflowRun> for RunRow {
    fn from(run: WorkflowRun) -> Self {
        let id = run.id.to_string();
        Self {
            display_id: id.chars().take(13).collect(),
            id,
            workflow_name: run.workflow_name,
            status: Status::run(&run.status),
            cost_usd: run.cost_usd.to_string(),
            created: run.created_at.format("%b %d, %Y · %H:%M UTC").to_string(),
        }
    }
}

struct TaskRow {
    state_name: String,
    visit_index: u32,
    status: Status,
    lease_owner: String,
}
struct EventRow { seq: i64, event_type: String, created_at: String }

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    csrf_token: String,
    runs: Vec<RunRow>,
    success_rate: String,
    total_cost: String,
    running: usize,
    selected: Option<Pipeline>,
}

struct WorkflowRow {
    name: String,
    version: String,
    start_at: String,
    states: String,
    states_count: usize,
    sha256: String,
    sha_short: String,
    source: &'static str,
    runs_count: usize,
    latest_run_id: Option<String>,
    latest_run_created: String,
}

#[derive(Template)]
#[template(path = "workflows.html")]
struct WorkflowsTemplate {
    csrf_token: String,
    workflows: Vec<WorkflowRow>,
}

struct WorkflowStateRow {
    name: String,
    kind: &'static str,
    is_start: bool,
    targets: String,
    details: String,
}

#[derive(Template)]
#[template(path = "workflow.html")]
struct WorkflowDetailTemplate {
    csrf_token: String,
    name: String,
    version: String,
    start_at: String,
    sha256: String,
    source: &'static str,
    states: Vec<WorkflowStateRow>,
    runs: Vec<RunRow>,
    yaml: String,
}

#[derive(Template)]
#[template(path = "pipeline.html")]
struct PipelineTemplate<'a> {
    line: &'a Pipeline,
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
    approval_status: Option<ApprovalStatus>,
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
    #[serde(default)]
    pub csrf_token: String,
}

fn csrf_error() -> ApiError {
    ApiError {
        status: StatusCode::FORBIDDEN,
        error_type: "urn:factory:error:csrf",
        title: "Forbidden",
        detail: "CSRF validation failed".to_owned(),
        request_id: None,
        retry_after_secs: None,
        www_authenticate_bearer: false,
    }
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

fn state_kind(state: &StateDef) -> &'static str {
    match state {
        StateDef::Task(_) => "task",
        StateDef::WaitForApproval(_) => "wait_for_approval",
        StateDef::Choice(_) => "choice",
        StateDef::Pass(_) => "pass",
        StateDef::Succeed(_) => "succeed",
        StateDef::Fail(_) => "fail",
    }
}

fn workflow_row(def: &WorkflowDef, sha256: String, source: &'static str) -> WorkflowRow {
    WorkflowRow {
        name: def.name.clone(),
        version: def.version.clone(),
        start_at: def.start_at.clone(),
        states: def
            .states
            .iter()
            .map(|(name, state)| format!("{name} ({})", state_kind(state)))
            .collect::<Vec<_>>()
            .join(", "),
        states_count: def.states.len(),
        sha_short: sha256.chars().take(12).collect(),
        sha256,
        source,
        runs_count: 0,
        latest_run_id: None,
        latest_run_created: String::new(),
    }
}

/// Lists every workflow loaded into the factory: each distinct definition
/// (by canonical SHA-256) carried by a stored run. There is no built-in
/// default workflow; runs must carry their workflow YAML explicitly.
///
/// # Errors
///
/// Returns the store-derived `ApiError` when listing recent runs fails.
pub async fn workflows(State(state): State<WebState>, Extension(csrf): Extension<CsrfToken>) -> Result<Response, ApiError> {
    let runs = state
        .api
        .run_store
        .list_runs(MAX_UI_WORKFLOW_RUNS)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;

    let mut workflows: Vec<WorkflowRow> = Vec::new();
    let mut by_sha: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    // `list_runs` is newest-first, so the first run seen per workflow is its latest.
    for run in &runs {
        let sha = run.workflow_sha256.as_str().to_owned();
        if let Some(&idx) = by_sha.get(&sha) {
            if let Some(row) = workflows.get_mut(idx) {
                row.runs_count += 1;
                if row.latest_run_id.is_none() {
                    row.latest_run_id = Some(run.id.to_string());
                    row.latest_run_created = run.created_at.format("%b %d, %Y · %H:%M UTC").to_string();
                }
            }
            continue;
        }
        let mut row = match factory_dsl::parse_and_validate(&run.workflow_yaml) {
            Ok(def) => workflow_row(&def, sha.clone(), "From runs"),
            Err(_) => WorkflowRow {
                name: run.workflow_name.clone(),
                version: "—".to_owned(),
                start_at: "—".to_owned(),
                states: "Definition no longer validates".to_owned(),
                states_count: 0,
                sha_short: sha.chars().take(12).collect(),
                sha256: sha.clone(),
                source: "From runs",
                runs_count: 0,
                latest_run_id: None,
                latest_run_created: String::new(),
            },
        };
        row.runs_count = 1;
        row.latest_run_id = Some(run.id.to_string());
        row.latest_run_created = run.created_at.format("%b %d, %Y · %H:%M UTC").to_string();
        by_sha.insert(sha, workflows.len());
        workflows.push(row);
    }

    render_html(&WorkflowsTemplate { csrf_token: csrf.0, workflows })
}

fn workspace_label(workspace: WorkspaceAccess) -> &'static str {
    match workspace {
        WorkspaceAccess::ReadOnly => "read_only",
        WorkspaceAccess::WritableWorktree => "writable_worktree",
    }
}

fn network_label(network: NetworkPolicy) -> &'static str {
    match network {
        NetworkPolicy::Disabled => "disabled",
        NetworkPolicy::Enabled => "enabled",
    }
}

fn idempotency_label(mode: IdempotencyMode) -> &'static str {
    match mode {
        IdempotencyMode::SafeToRepeat => "safe_to_repeat",
        IdempotencyMode::RequiresReconciliation => "requires_reconciliation",
    }
}

fn state_details(state: &StateDef) -> String {
    match state {
        StateDef::Task(task) => {
            let (action, workspace, network) = match task.action {
                TaskAction::OmpYolo { workspace, network, .. } => ("omp_yolo", workspace, network),
                TaskAction::Command { workspace, network, .. } => ("command", workspace, network),
                TaskAction::GitPublish { workspace, network, .. } => ("git_publish", workspace, network),
            };
            let mut parts = vec![
                format!("action: {action}"),
                format!("workspace: {}", workspace_label(workspace)),
                format!("network: {}", network_label(network)),
                format!("idempotency: {}", idempotency_label(task.effective_idempotency())),
            ];
            if !task.retry.is_empty() {
                parts.push(format!("retry: {} rule(s)", task.retry.len()));
            }
            if !task.catch.is_empty() {
                parts.push(format!("catch: {} rule(s)", task.catch.len()));
            }
            if task.end {
                parts.push("end: true".to_owned());
            }
            parts.join(" · ")
        }
        StateDef::WaitForApproval(gate) => {
            format!("plan: {} · timeout: {}s · prompt: {}", gate.plan_artifact, gate.timeout_secs, gate.prompt)
        }
        StateDef::Choice(choice) => match &choice.default {
            Some(default) => format!("{} choice(s) · default: {default}", choice.choices.len()),
            None => format!("{} choice(s) · no default", choice.choices.len()),
        },
        StateDef::Pass(pass) => {
            if pass.end { "end: true".to_owned() } else { "—".to_owned() }
        }
        StateDef::Succeed(_) => "terminal success".to_owned(),
        StateDef::Fail(fail) => format!("{}: {}", fail.error_code, fail.cause),
    }
}

/// Detail view for one loaded workflow, addressed by its canonical SHA-256:
/// any distinct definition carried by a stored run.
///
/// # Errors
///
/// Returns a not-found `ApiError` when `sha256` is not a valid hash or no
/// stored run carries that workflow, and the store-derived `ApiError` when
/// listing recent runs fails.
pub async fn workflow_detail(
    State(state): State<WebState>,
    Extension(csrf): Extension<CsrfToken>,
    Path(sha256): Path<String>,
) -> Result<Response, ApiError> {
    let sha = Sha256Hex::parse(&sha256).map_err(|_| ApiError::not_found("workflow not found"))?;
    let runs = state
        .api
        .run_store
        .list_runs(MAX_UI_WORKFLOW_RUNS)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;

    let Some(run) = runs.iter().find(|run| run.workflow_sha256 == sha) else {
        return Err(ApiError::not_found("workflow not found"));
    };
    let (def, source, yaml, fallback_name) = (
        factory_dsl::parse_and_validate(&run.workflow_yaml).ok(),
        "From runs",
        run.workflow_yaml.clone(),
        run.workflow_name.clone(),
    );

    let states = def.as_ref().map_or_else(Vec::new, |def| {
        def.states
            .iter()
            .map(|(name, state)| WorkflowStateRow {
                name: name.clone(),
                kind: state_kind(state),
                is_start: *name == def.start_at,
                targets: {
                    let targets = factory_dsl::validate::outgoing_targets(state);
                    if targets.is_empty() { "— (terminal)".to_owned() } else { targets.join(", ") }
                },
                details: state_details(state),
            })
            .collect()
    });

    render_html(&WorkflowDetailTemplate {
        csrf_token: csrf.0,
        name: def.as_ref().map_or(fallback_name, |def| def.name.clone()),
        version: def.as_ref().map_or_else(|| "—".to_owned(), |def| def.version.clone()),
        start_at: def.as_ref().map_or_else(|| "—".to_owned(), |def| def.start_at.clone()),
        sha256,
        source,
        states,
        runs: runs
            .into_iter()
            .filter(|run| run.workflow_sha256 == sha)
            .map(RunRow::from)
            .collect(),
        yaml,
    })
}

/// # Errors
///
/// Returns the store-derived `ApiError` when listing runs or loading the
/// latest run's pipeline tasks fails.
// Counts are bounded by the UI run-list limit, far below 2^53, so the f64 percentage cannot lose precision in practice.
#[allow(clippy::cast_precision_loss)]
pub async fn index(State(state): State<WebState>, Extension(csrf): Extension<CsrfToken>) -> Result<Response, ApiError> {
    let runs = state.api.run_store.list_runs(MAX_UI_RUNS).await.map_err(|e| ApiError::from_store(e, None))?;
    let selected = match runs.first() {
        Some(run) => Some(load_pipeline(&state, run).await?),
        None => None,
    };
    let running = runs.iter().filter(|r| r.status == RunStatus::Running).count();
    let completed = runs.iter().filter(|r| matches!(r.status,
        RunStatus::Succeeded | RunStatus::Failed { .. } | RunStatus::Cancelled | RunStatus::TimedOut
    )).count();
    let succeeded = runs.iter().filter(|r| r.status == RunStatus::Succeeded).count();
    let success_rate = if completed == 0 {
        "—".to_owned()
    } else {
        format!("{:.1}%", succeeded as f64 / completed as f64 * 100.0)
    };
    let total_cost = runs.iter().map(|r| r.cost_usd).sum::<CostUsd>().to_string();
    render_html(&IndexTemplate {
        csrf_token: csrf.0,
        runs: runs.into_iter().map(RunRow::from).collect(),
        success_rate, total_cost, running, selected,
    })
}

async fn load_pipeline(state: &WebState, run: &WorkflowRun) -> Result<Pipeline, ApiError> {
    let tasks = state.api.run_store.list_tasks(run.id).await.map_err(|e| ApiError::from_store(e, None))?;
    Ok(Pipeline::new(run, &tasks))
}

pub(crate) async fn pipeline(State(state): State<WebState>, Path(run_id): Path<Uuid>) -> Result<Response, ApiError> {
    let run = state.api.run_store.get_run(RunId::from_uuid(run_id)).await.map_err(|e| ApiError::from_store(e, None))?;
    let line = load_pipeline(&state, &run).await?;
    render_html(&PipelineTemplate { line: &line })
}

/// # Errors
///
/// Returns the store-derived `ApiError` when loading the run, its tasks,
/// its latest approval, or its events fails.
pub async fn run_detail(State(state): State<WebState>, Extension(csrf): Extension<CsrfToken>, Path(run_id): Path<Uuid>) -> Result<Response, ApiError> {
    let id = RunId::from_uuid(run_id);
    let run = state.api.run_store.get_run(id).await.map_err(|e| ApiError::from_store(e, None))?;
    let tasks = state.api.run_store.list_tasks(id).await.map_err(|e| ApiError::from_store(e, None))?;
    let approval = state.api.run_store.get_latest_approval(id).await.map_err(|e| ApiError::from_store(e, None))?;
    let events = state.api.run_store.list_events(id, 0, MAX_UI_EVENTS).await.map_err(|e| ApiError::from_store(e, None))?;

    let (plan_html, approval_status, approval_plan_sha256) = match approval {
        Some(ref req) => {
            let html = match state.api.artifact_store.get_artifact(req.binding.plan_artifact_id).await {
                Ok(art) => Some(SanitizedHtml::from_markdown(&String::from_utf8_lossy(&art.body))),
                Err(_) => None,
            };
            (html, Some(req.status), req.binding.plan_sha256.as_str().to_owned())
        }
        None => (None, None, String::new()),
    };

    render_html(&RunTemplate {
        csrf_token: csrf.0,
        line: Pipeline::new(&run, &tasks),
        cost_usd: run.cost_usd.to_string(),
        created: run.created_at.format("%b %d, %Y · %H:%M UTC").to_string(),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url,
        base_commit_sha: run.base_commit_sha,
        plan_html,
        approval_status,
        approval_plan_sha256,
        tasks: tasks.into_iter().map(|t| TaskRow {
            state_name: t.state_name.to_string(),
            visit_index: t.visit_index,
            status: Status::task(t.status),
            lease_owner: t.lease_owner.map_or_else(String::new, |w| w.to_string()),
        }).collect(),
        events: events.into_iter().map(|e| EventRow {
            seq: e.seq,
            event_type: e.event_type,
            created_at: e.created_at.to_rfc3339(),
        }).collect(),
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
    Extension(principal): Extension<Principal>,
    headers: axum::http::HeaderMap,
    Path(run_id): Path<Uuid>,
    Form(form): Form<UiDecisionForm>,
) -> Result<Redirect, ApiError> {
    if !csrf_valid(&headers, &state.api.api_keys, Some(&form.csrf_token)) {
        return Err(csrf_error());
    }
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

