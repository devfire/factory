//! Start-a-run UI (`GET /ui/runs/new`, `POST /ui/runs`), calling the same
//! `CreateRunApiRequest::into_domain`, `RepositoryService`, `RunService`, and
//! `WorkItemService` paths as `/v1`.

use askama::Template;
use axum::extract::{Extension, Form, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::CreateRunApiRequest;
use factory_api::error::ApiError;
use factory_api::services::work_items::ManualWorkItemInput;
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, RepositoryId, WorkflowId};
use factory_core::intake::WorkPriority;
use factory_core::model::LimitCeiling;
use serde::Deserialize;
use uuid::Uuid;

use super::common::{render_html, require_csrf};
use crate::WebState;
use crate::auth::CsrfToken;

struct RepoOption {
    id: Uuid,
    label: String,
}

struct WorkflowOption {
    id: Uuid,
    name: String,
}

#[derive(Template)]
#[template(path = "run_new.html")]
struct RunNewTemplate {
    csrf_token: String,
    idempotency_key: String,
    repositories: Vec<RepoOption>,
    workflows: Vec<WorkflowOption>,
}

/// `GET /ui/runs/new` — render the start-run form.
///
/// # Errors
///
/// Returns `ApiError` when listing repositories or workflows fails.
pub async fn run_new(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let repos = state
        .api
        .repositories()
        .list(&auth, 200)
        .await?
        .into_iter()
        .filter(|repo| repo.settings.run_access.permits(&auth))
        .map(|repo| RepoOption {
            id: repo.id.as_uuid(),
            label: format!("{}/{}", repo.owner, repo.name),
        })
        .collect();
    let workflows = state
        .api
        .workflows()
        .list(&auth, None, 200)
        .await?
        .into_iter()
        .map(|wf| WorkflowOption {
            id: wf.id.as_uuid(),
            name: wf.name,
        })
        .collect();
    render_html(&RunNewTemplate {
        csrf_token: csrf.0,
        idempotency_key: Uuid::new_v4().to_string(),
        repositories: repos,
        workflows,
    })
}

#[derive(Debug, Deserialize)]
pub struct UiCreateRunForm {
    pub csrf_token: String,
    #[serde(default)]
    pub idempotency_key: String,
    #[serde(default)]
    pub repository_id: String,
    #[serde(default)]
    pub repo_url: String,
    #[serde(default)]
    pub git_ref: String,
    #[serde(default)]
    pub base_commit_sha: String,
    #[serde(default)]
    pub workflow_id: String,
    #[serde(default)]
    pub workflow_yaml: String,
    #[serde(default)]
    pub title: String,
    pub prompt: String,
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub enqueue_backlog: Option<String>,
}

fn opt_non_empty(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn parse_opt_uuid(raw: &str, field: &str) -> Result<Option<Uuid>, ApiError> {
    match opt_non_empty(raw) {
        None => Ok(None),
        Some(val) => Uuid::parse_str(&val)
            .map(Some)
            .map_err(|_| ApiError::unprocessable(format!("invalid {field} UUID"))),
    }
}

fn parse_priority(raw: &str) -> Result<WorkPriority, ApiError> {
    match raw.trim() {
        "" | "normal" => Ok(WorkPriority::Normal),
        "low" => Ok(WorkPriority::Low),
        "high" => Ok(WorkPriority::High),
        "urgent" => Ok(WorkPriority::Urgent),
        other => Err(ApiError::unprocessable(format!(
            "invalid priority `{other}`"
        ))),
    }
}

/// `POST /ui/runs` — start a run immediately or enqueue a work item into the
/// prioritised backlog, reusing the exact `/v1` validation and service paths.
///
/// # Errors
///
/// Returns RFC 9457 `ProblemDetails` on CSRF, validation, authorization, or store failure.
pub async fn create_run(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<UiCreateRunForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    let repository_id = parse_opt_uuid(&form.repository_id, "repository_id")?;
    let workflow_id = parse_opt_uuid(&form.workflow_id, "workflow_id")?;
    let workflow_yaml = opt_non_empty(&form.workflow_yaml);
    let enqueue = form
        .enqueue_backlog
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "on"));

    if enqueue {
        if workflow_yaml.is_some() {
            return Err(ApiError::unprocessable(
                "inline workflow_yaml is not supported when enqueuing to the backlog",
            ));
        }
        let repo_id = repository_id.ok_or_else(|| {
            ApiError::unprocessable("repository_id is required when enqueuing to the backlog")
        })?;
        let wf_id = workflow_id.ok_or_else(|| {
            ApiError::unprocessable("workflow_id is required when enqueuing to the backlog")
        })?;
        let target_ref = opt_non_empty(&form.git_ref).unwrap_or_else(|| "HEAD".to_owned());
        let title = opt_non_empty(&form.title).unwrap_or_else(|| {
            form.prompt
                .lines()
                .next()
                .unwrap_or("Manual work item")
                .chars()
                .take(120)
                .collect()
        });
        let input = ManualWorkItemInput {
            repository_id: RepositoryId::from_uuid(repo_id),
            title,
            body: String::new(),
            prompt: Some(form.prompt),
            target_ref,
            workflow_id: WorkflowId::from_uuid(wf_id),
            verify_command: Vec::new(),
            limits: LimitCeiling::default(),
            priority: parse_priority(&form.priority)?,
            external_dedup_key: None,
        };
        state.api.work_items().submit_manual(&auth, input).await?;
        return Ok(Redirect::to("/ui/work-items").into_response());
    }

    let raw_key =
        opt_non_empty(&form.idempotency_key).unwrap_or_else(|| Uuid::new_v4().to_string());
    let key =
        IdempotencyKey::parse(&raw_key).map_err(|e| ApiError::unprocessable(e.to_string()))?;

    let base_commit_sha = match (repository_id, opt_non_empty(&form.base_commit_sha)) {
        (_, Some(sha)) => sha,
        (Some(repo_id), None) => {
            let git_ref = opt_non_empty(&form.git_ref).unwrap_or_else(|| "HEAD".to_owned());
            state
                .api
                .repositories()
                .resolve_ref(&auth, RepositoryId::from_uuid(repo_id), &git_ref)
                .await?
                .to_string()
        }
        (None, None) => String::new(),
    };

    let wire_req = CreateRunApiRequest {
        repository_id,
        repo_url: opt_non_empty(&form.repo_url),
        base_commit_sha,
        prompt: form.prompt,
        workflow_id,
        workflow_revision: None,
        workflow_name: None,
        workflow_yaml,
        llm_provider_ids: Vec::new(),
        mcp_server_ids: Vec::new(),
        verify_command: Vec::new(),
        limits: None,
    };
    let domain_req = wire_req.into_domain(state.api.config.allow_local_repos)?;
    let outcome = state.api.runs().create(&auth, &key, &domain_req).await?;
    let run = outcome.into_inner();
    Ok(Redirect::to(&format!("/ui/runs/{}", run.id)).into_response())
}
