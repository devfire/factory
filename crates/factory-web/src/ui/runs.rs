//! Run list (`/ui`) and pipeline strip (`/ui/runs/{id}/pipeline`):
//! the index page with KPI summary, plus the pipeline fragment feed.

use askama::Template;
use axum::extract::{Extension, Path, State};
use axum::response::Response;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::{RunEvent, WorkflowRun};
use uuid::Uuid;

use super::common::{MAX_UI_RUNS, TenantSwitcher, render_html, tenant_switcher};
use super::rows::RunRow;
use super::snapshot::summary_stats;
use super::workflow::Pipeline;
use crate::WebState;
use crate::auth::CsrfToken;

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    runs: Vec<RunRow>,
    success_rate: String,
    total_cost: String,
    running: usize,
    selected: Option<Pipeline>,
}

#[derive(Template)]
#[template(path = "pipeline.html")]
struct PipelineTemplate<'a> {
    line: &'a Pipeline,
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
    let runs = state.api.runs().list_summaries(&auth, MAX_UI_RUNS).await?;
    let selected = match runs.first() {
        Some(latest) => {
            let run = state.api.runs().get(&auth, latest.id).await?;
            Some(load_pipeline(&state, &auth, &run).await?)
        }
        None => None,
    };
    let summary = summary_stats(&runs);
    render_html(&IndexTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        runs: runs.iter().map(RunRow::from).collect(),
        success_rate: summary.success_rate,
        total_cost: summary.total_cost,
        running: summary.running,
        selected,
    })
}

/// Loads a run's newest events, oldest first. A run with more than
/// `MAX_RECENT_EVENTS_QUERY` events loses its earliest ones here; the per-run
/// SSE stream still replays them all.
pub(super) async fn load_run_events(
    state: &WebState,
    auth: &AuthContext,
    run_id: RunId,
) -> Result<Vec<RunEvent>, ApiError> {
    state.api.runs().recent_events(auth, run_id).await
}

pub(super) async fn load_pipeline(
    state: &WebState,
    auth: &AuthContext,
    run: &WorkflowRun,
) -> Result<Pipeline, ApiError> {
    let tasks = state.api.runs().tasks(auth, run.id).await?;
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
        .runs()
        .get(&auth, RunId::from_uuid(run_id))
        .await?;
    let line = load_pipeline(&state, &auth, &run).await?;
    render_html(&PipelineTemplate { line: &line })
}
