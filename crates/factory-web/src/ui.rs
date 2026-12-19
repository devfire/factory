use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::{DateTime, Utc};
use factory_api::error::ApiError;
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, RunId};
use factory_core::model::{
    ApprovalDecision, ApprovalStatus, CostUsd, RunEvent, RunStatus, WorkflowRun,
};
use factory_core::ports::MAX_EVENTS_PAGE_QUERY;
use factory_dsl::{
    IdempotencyMode, NetworkPolicy, StateDef, TaskAction, WorkflowDef, WorkspaceAccess,
};
use pulldown_cmark::{Options, Parser, html};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::WebState;
use crate::auth::{CsrfToken, csrf_matches};

mod llm_providers;
mod workflow;
mod workflows;
pub use llm_providers::{disconnect_llm_provider, list_llm_providers, set_llm_provider_enabled};
use workflow::{Pipeline, Status};
pub use workflows::{
    SafeScriptJson, create_workflow, create_workflow_revision, delete_workflow, workflow_detail,
    workflow_edit, workflow_new, workflow_snapshot, workflow_validate, workflows,
};

pub(crate) const MAX_UI_RUNS: u32 = 50;
/// `PgStore::list_runs` caps at 500; scanning that window finds every distinct
/// workflow definition the factory has loaded via a run.
const MAX_UI_WORKFLOW_RUNS: u32 = 500;
const MAX_UI_EVENTS: u32 = 100;
/// Upper bound on events scanned to fill the pipeline live strips.
/// `list_events` only pages forward from a cursor, so reaching the tail
/// of a long run costs one query per `MAX_EVENTS_PAGE_QUERY` events;
/// past this bound the strips show the newest events within the window.
const MAX_UI_EVENT_SCAN: u32 = 5_000;
const MAX_COMMENT_BYTES: usize = 4096;

/// HTML that has passed through `ammonia::clean` at render time.
/// The private inner field makes passing un-sanitized HTML to `|safe` unrepresentable.
pub struct SanitizedHtml(String);

impl SanitizedHtml {
    #[must_use]
    pub fn from_markdown(markdown: &str) -> Self {
        let mut raw = String::new();
        html::push_html(
            &mut raw,
            Parser::new_ext(
                markdown,
                Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH,
            ),
        );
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

impl From<&WorkflowRun> for RunRow {
    fn from(run: &WorkflowRun) -> Self {
        let id = run.id.to_string();
        Self {
            display_id: id.chars().take(13).collect(),
            id,
            workflow_name: run.workflow_name.clone(),
            status: Status::run(&run.status),
            cost_usd: run.cost_usd.to_string(),
            created: fmt_ts(run.created_at),
        }
    }
}

impl From<WorkflowRun> for RunRow {
    fn from(run: WorkflowRun) -> Self {
        Self::from(&run)
    }
}

struct TaskRow {
    state_name: String,
    visit_index: u32,
    status: Status,
    lease_owner: String,
}
struct EventRow {
    seq: i64,
    event_type: String,
    created_at: String,
}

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

struct WorkflowStateRow {
    name: String,
    kind: &'static str,
    is_start: bool,
    targets: String,
    details: String,
}

#[derive(Template)]
#[template(path = "pipeline.html")]
struct PipelineTemplate<'a> {
    line: &'a Pipeline,
}

/// Aggregates shown in the index KPI strip; shared by the SSR page and the
/// `/ui/events` SSE snapshot so the two can never disagree.
pub(crate) struct SummaryStats {
    pub(crate) success_rate: String,
    pub(crate) total_cost: String,
    pub(crate) running: usize,
}

// Counts are bounded by the UI run-list limit, far below 2^53, so the f64 percentage cannot lose precision in practice.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn summary_stats(runs: &[WorkflowRun]) -> SummaryStats {
    let running = runs
        .iter()
        .filter(|r| r.status == RunStatus::Running)
        .count();
    let completed = runs
        .iter()
        .filter(|r| {
            matches!(
                r.status,
                RunStatus::Succeeded
                    | RunStatus::Failed { .. }
                    | RunStatus::Cancelled
                    | RunStatus::TimedOut
            )
        })
        .count();
    let succeeded = runs
        .iter()
        .filter(|r| r.status == RunStatus::Succeeded)
        .count();
    let success_rate = if completed == 0 {
        "—".to_owned()
    } else {
        format!("{:.1}%", succeeded as f64 / completed as f64 * 100.0)
    };
    let total_cost = runs.iter().map(|r| r.cost_usd).sum::<CostUsd>().to_string();
    SummaryStats {
        success_rate,
        total_cost,
        running,
    }
}

/// One run as sent in the `/ui/events` SSE snapshot. Field values mirror
/// `RunRow` exactly (same truncation/date format) so the client renders
/// rows identically to the SSR table.
#[derive(Serialize)]
pub(crate) struct RunSnapshotRow {
    pub(crate) id: String,
    pub(crate) display_id: String,
    pub(crate) workflow_name: String,
    pub(crate) status_class: &'static str,
    pub(crate) status_label: &'static str,
    pub(crate) cost_usd: String,
    pub(crate) created: String,
}

impl From<RunRow> for RunSnapshotRow {
    fn from(row: RunRow) -> Self {
        Self {
            id: row.id,
            display_id: row.display_id,
            workflow_name: row.workflow_name,
            status_class: row.status.class,
            status_label: row.status.label,
            cost_usd: row.cost_usd,
            created: row.created,
        }
    }
}

#[derive(Serialize)]
struct RunsSnapshotJson<'a> {
    runs: Vec<RunSnapshotRow>,
    total: usize,
    success_rate: &'a str,
    total_cost: &'a str,
    running: usize,
}

/// JSON snapshot of the run list plus a change signature for SSE dedupe:
/// the signature covers everything the client renders (identity, order,
/// status, cost) plus `updated_at`/`transitions_count`, so any visible
/// change — and any state transition behind one — produces a new emit.
pub(crate) struct RunsSnapshot {
    pub(crate) signature: String,
    pub(crate) json: String,
}

pub(crate) fn runs_snapshot(runs: &[WorkflowRun]) -> Result<RunsSnapshot, serde_json::Error> {
    let stats = summary_stats(runs);
    let mut signature = String::new();
    let rows = runs
        .iter()
        .map(|run| {
            let row = RunRow::from(run);
            signature.push_str(&row.id);
            signature.push('|');
            signature.push_str(row.status.class);
            signature.push('|');
            signature.push_str(&row.workflow_name);
            signature.push('|');
            signature.push_str(&row.cost_usd);
            signature.push('|');
            signature.push_str(&run.transitions_count.to_string());
            signature.push('|');
            signature.push_str(&run.updated_at.to_rfc3339());
            signature.push(';');
            RunSnapshotRow::from(row)
        })
        .collect();
    let json = serde_json::to_string(&RunsSnapshotJson {
        total: runs.len(),
        success_rate: &stats.success_rate,
        total_cost: &stats.total_cost,
        running: stats.running,
        runs: rows,
    })?;
    Ok(RunsSnapshot { signature, json })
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

pub(super) fn store_err(e: StoreError) -> ApiError {
    ApiError::from_store(e, None)
}

pub(super) fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.format("%b %d, %Y · %H:%M UTC").to_string()
}

pub(super) fn require_csrf(csrf: &CsrfToken, token: Option<&str>) -> Result<(), ApiError> {
    if csrf_matches(csrf, token) {
        Ok(())
    } else {
        Err(csrf_error())
    }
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
    let body = tmpl
        .render()
        .map_err(|_| internal_error("failed to render HTML template"))?;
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

fn state_rows(def: &WorkflowDef) -> Vec<WorkflowStateRow> {
    def.states
        .iter()
        .map(|(name, state)| {
            let targets = factory_dsl::validate::outgoing_targets(state);
            WorkflowStateRow {
                name: name.clone(),
                kind: state_kind(state),
                is_start: *name == def.start_at,
                targets: if targets.is_empty() {
                    "— (terminal)".to_owned()
                } else {
                    targets.join(", ")
                },
                details: state_details(state),
            }
        })
        .collect()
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
                TaskAction::OmpYolo {
                    workspace, network, ..
                } => ("omp_yolo", workspace, network),
                TaskAction::Command {
                    workspace, network, ..
                } => ("command", workspace, network),
                TaskAction::GitPublish {
                    workspace, network, ..
                } => ("git_publish", workspace, network),
            };
            let mut parts = vec![
                format!("action: {action}"),
                format!("workspace: {}", workspace_label(workspace)),
                format!("network: {}", network_label(network)),
                format!(
                    "idempotency: {}",
                    idempotency_label(task.effective_idempotency())
                ),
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
            format!(
                "plan: {} · timeout: {}s · prompt: {}",
                gate.plan_artifact, gate.timeout_secs, gate.prompt
            )
        }
        StateDef::Choice(choice) => match &choice.default {
            Some(default) => format!("{} choice(s) · default: {default}", choice.choices.len()),
            None => format!("{} choice(s) · no default", choice.choices.len()),
        },
        StateDef::Pass(pass) => {
            if pass.end {
                "end: true".to_owned()
            } else {
                "—".to_owned()
            }
        }
        StateDef::Succeed(_) => "terminal success".to_owned(),
        StateDef::Fail(fail) => format!("{}: {}", fail.error_code, fail.cause),
    }
}

/// # Errors
///
/// Returns the store-derived `ApiError` when listing runs or loading the
/// latest run's pipeline tasks fails.
pub async fn index(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let runs = state
        .api
        .run_store
        .list_runs(&auth, MAX_UI_RUNS)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let selected = match runs.first() {
        Some(run) => Some(load_pipeline(&state, &auth, run).await?),
        None => None,
    };
    let stats = summary_stats(&runs);
    render_html(&IndexTemplate {
        csrf_token: csrf.0,
        runs: runs.into_iter().map(RunRow::from).collect(),
        success_rate: stats.success_rate,
        total_cost: stats.total_cost,
        running: stats.running,
        selected,
    })
}

/// Loads a run's events oldest-first by paging `list_events` to the tail
/// (bounded by `MAX_UI_EVENT_SCAN`), for the pipeline live strips.
async fn load_run_events(
    state: &WebState,
    auth: &AuthContext,
    run_id: RunId,
) -> Result<Vec<RunEvent>, ApiError> {
    let mut events = Vec::new();
    let mut after_seq = 0;
    while u32::try_from(events.len()).unwrap_or(u32::MAX) < MAX_UI_EVENT_SCAN {
        let page = state
            .api
            .run_store
            .list_events(auth, run_id, after_seq, MAX_EVENTS_PAGE_QUERY)
            .await
            .map_err(|e| ApiError::from_store(e, None))?;
        if page.is_empty() {
            break;
        }
        after_seq = page.last().map_or(after_seq, |event| event.seq);
        events.extend(page);
    }
    Ok(events)
}

async fn load_pipeline(
    state: &WebState,
    auth: &AuthContext,
    run: &WorkflowRun,
) -> Result<Pipeline, ApiError> {
    let tasks = state
        .api
        .run_store
        .list_tasks(auth, run.id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let events = load_run_events(state, auth, run.id).await?;
    Ok(Pipeline::new(run, &tasks, &events))
}

pub(crate) async fn pipeline(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let run = state
        .api
        .run_store
        .get_run(&auth, RunId::from_uuid(run_id))
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let line = load_pipeline(&state, &auth, &run).await?;
    render_html(&PipelineTemplate { line: &line })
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

    let (plan_html, approval_status, approval_plan_sha256) = match approval {
        Some(ref req) => {
            let html = match state
                .api
                .artifact_store
                .get_artifact(&auth, req.binding.plan_artifact_id)
                .await
            {
                Ok(art) => Some(SanitizedHtml::from_markdown(&String::from_utf8_lossy(
                    &art.body,
                ))),
                Err(_) => None,
            };
            (
                html,
                Some(req.status),
                req.binding.plan_sha256.as_str().to_owned(),
            )
        }
        None => (None, None, String::new()),
    };

    let events_window_start = events
        .len()
        .saturating_sub(usize::try_from(MAX_UI_EVENTS).unwrap_or(usize::MAX));
    render_html(&RunTemplate {
        csrf_token: csrf.0,
        line: Pipeline::new(&run, &tasks, &events),
        cost_usd: run.cost_usd.to_string(),
        created: fmt_ts(run.created_at),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url,
        base_commit_sha: run.base_commit_sha,
        plan_html,
        approval_status,
        approval_plan_sha256,
        tasks: tasks
            .into_iter()
            .map(|t| TaskRow {
                state_name: t.state_name.to_string(),
                visit_index: t.visit_index,
                status: Status::task(t.status),
                lease_owner: t.lease_owner.map_or_else(String::new, |w| w.to_string()),
            })
            .collect(),
        // The detail list is the recent window; the full log stays on the
        // per-run SSE stream (`/ui/runs/{id}/events`).
        events: events
            .into_iter()
            .skip(events_window_start)
            .map(|e| EventRow {
                seq: e.seq,
                event_type: e.event_type,
                created_at: e.created_at.to_rfc3339(),
            })
            .collect(),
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
        .run_store
        .decide_approval_idempotent(
            &auth,
            &key,
            RunId::from_uuid(run_id),
            &decision,
            state.api.clock.now(),
        )
        .await
        .map_err(|e| ApiError::from_store(e, None))?;

    metrics::counter!("factory_approvals_total", "decision" => label).increment(1);
    Ok(Redirect::to(&format!("/ui/runs/{run_id}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use factory_core::ids::Sha256Hex;
    use factory_core::model::{CostUsd, RunLimits};

    fn test_run(id: Uuid, status: RunStatus, cost: CostUsd) -> WorkflowRun {
        let now = Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0).unwrap();
        WorkflowRun {
            id: RunId::from_uuid(id),
            tenant_id: Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "wf".to_owned(),
            workflow_yaml: String::new(),
            workflow_sha256: Sha256Hex::parse(&"0".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            base_commit_sha: "abc".to_owned(),
            prompt: String::new(),
            verify_command: Vec::new(),
            status,
            limits: RunLimits::default(),
            transitions_count: 1,
            active_seconds: 0,
            cost_usd: cost,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now,
        }
    }

    #[test]
    fn summary_stats_counts_running_success_and_spend() {
        let runs = vec![
            test_run(
                Uuid::from_u128(1),
                RunStatus::Running,
                CostUsd::from_usd_whole(1),
            ),
            test_run(
                Uuid::from_u128(2),
                RunStatus::Succeeded,
                CostUsd::from_usd_whole(2),
            ),
            test_run(
                Uuid::from_u128(3),
                RunStatus::Failed {
                    error_code: "boom".to_owned(),
                    message: "boom".to_owned(),
                },
                CostUsd::from_usd_whole(3),
            ),
        ];
        let stats = summary_stats(&runs);
        assert_eq!(stats.running, 1);
        assert_eq!(stats.success_rate, "50.0%");
        assert_eq!(stats.total_cost, "6.0000");
    }

    #[test]
    fn snapshot_signature_changes_with_status_cost_and_membership() {
        let a = test_run(Uuid::from_u128(1), RunStatus::Running, CostUsd::ZERO);
        let b = test_run(Uuid::from_u128(2), RunStatus::Pending, CostUsd::ZERO);
        let base = runs_snapshot(&[a.clone(), b.clone()]).unwrap();
        let same = runs_snapshot(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(base.signature, same.signature);

        let mut status_changed = a.clone();
        status_changed.status = RunStatus::Succeeded;
        assert_ne!(
            base.signature,
            runs_snapshot(&[status_changed, b.clone()])
                .unwrap()
                .signature
        );

        let mut cost_changed = a;
        cost_changed.cost_usd = CostUsd::from_usd_whole(1);
        assert_ne!(
            base.signature,
            runs_snapshot(&[cost_changed, b.clone()]).unwrap().signature
        );

        assert_ne!(base.signature, runs_snapshot(&[b]).unwrap().signature);
    }

    #[test]
    fn snapshot_json_carries_row_and_aggregate_fields() {
        let runs = vec![test_run(
            Uuid::from_u128(7),
            RunStatus::Running,
            CostUsd::from_usd_whole(2),
        )];
        let snapshot = runs_snapshot(&runs).unwrap();
        let value: serde_json::Value = serde_json::from_str(&snapshot.json).unwrap();
        assert_eq!(value["total"], 1);
        assert_eq!(value["running"], 1);
        assert_eq!(value["runs"][0]["status_class"], "running");
        assert_eq!(value["runs"][0]["status_label"], "Running");
        assert_eq!(value["runs"][0]["workflow_name"], "wf");
    }
}
