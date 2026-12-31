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

#[cfg(test)]
mod tests {
    use super::*;
    use askama::Template;
    use factory_core::ids::{CommitSha, RunId, Sha256Hex};
    use factory_core::model::{CostUsd, RunLimits, RunStatus};

    /// #421: the action kind (`sublabel`) shows for start, terminal
    /// and revisited steps too, not only for plain middle steps.
    #[test]
    fn pipeline_renders_action_kind_for_start_step() {
        let now = chrono::Utc::now();
        let run = WorkflowRun {
            id: RunId::new(),
            tenant_id: uuid::Uuid::new_v4(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "start-omp".to_owned(),
            workflow_yaml: include_str!("../../../../examples/plan-review-loop.yaml").to_owned(),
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
            status: RunStatus::Running,
            limits: RunLimits::default(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let line = Pipeline::new(&run, &[], &[]);
        // The start state (Plan) is an omp_yolo task, so its action
        // kind must appear even though it also carries the START chip.
        assert!(
            line.stages
                .iter()
                .any(|s| s.is_start && s.sublabel == "omp_yolo"),
            "start stage should be omp_yolo"
        );
        let html = PipelineTemplate { line: &line }
            .render()
            .expect("pipeline template renders");
        assert!(html.contains("omp_yolo"), "action kind missing from HTML");
        assert!(html.contains("START"), "START chip missing from HTML");
    }
}
