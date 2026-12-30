//! Recurring schedules UI (`/ui/schedules*`), using the same request DTO
//! validation and `ScheduleService` as `/v1/schedules`.

use std::collections::HashMap;

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::{
    CreateScheduleRequest, MisfirePolicyDto, OverlapPolicyDto, UpdateScheduleRequest,
    WorkPriorityDto,
};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::ScheduleId;
use factory_core::intake::{MAX_SCHEDULES_PAGE, Schedule, ScheduleListCursor, SchedulePatch};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{
    TenantSwitcher, all_repositories, all_workflows, fmt_ts, render_html, require_csrf,
    tenant_switcher,
};
use crate::WebState;
use crate::auth::CsrfToken;

struct ScheduleRowView {
    id: Uuid,
    name: String,
    repository_label: String,
    workflow_id: Uuid,
    workflow_name: String,
    cron_expr: String,
    target_ref: String,
    prompt: String,
    priority: WorkPriorityDto,
    overlap_policy: OverlapPolicyDto,
    misfire_policy: MisfirePolicyDto,
    enabled: bool,
    next_fire: String,
    retry_at: Option<String>,
    last_fired: Option<String>,
    last_error: Option<String>,
}

impl ScheduleRowView {
    fn from_schedule(
        schedule: Schedule,
        repo_labels: &HashMap<Uuid, String>,
        workflow_names: &HashMap<Uuid, String>,
    ) -> Self {
        let repo_id = schedule.spec.repository_id.as_uuid();
        let workflow_id = schedule.spec.workflow_id.as_uuid();
        let repository_label = repo_labels
            .get(&repo_id)
            .cloned()
            .unwrap_or_else(|| short_uuid(repo_id));
        let workflow_name = workflow_names
            .get(&workflow_id)
            .cloned()
            .unwrap_or_else(|| short_uuid(workflow_id));
        Self {
            id: schedule.id.as_uuid(),
            name: schedule.spec.name,
            repository_label,
            workflow_id,
            workflow_name,
            cron_expr: schedule.spec.cron_expr,
            target_ref: schedule.spec.target_ref,
            prompt: schedule.spec.prompt,
            priority: WorkPriorityDto::from(schedule.spec.priority),
            overlap_policy: OverlapPolicyDto::from(schedule.spec.overlap_policy),
            misfire_policy: MisfirePolicyDto::from(schedule.spec.misfire_policy),
            enabled: schedule.spec.enabled,
            next_fire: fmt_ts(schedule.next_fire_at),
            retry_at: schedule.retry_at.map(fmt_ts),
            last_fired: schedule.last_fired_at.map(fmt_ts),
            last_error: schedule.last_error,
        }
    }
}

fn short_uuid(id: Uuid) -> String {
    id.to_string().chars().take(8).collect()
}

struct RepoOption {
    id: Uuid,
    label: String,
}

struct WorkflowOption {
    id: Uuid,
    name: String,
}

#[derive(Template)]
#[template(path = "schedules.html")]
struct SchedulesTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    is_admin: bool,
    schedules: Vec<ScheduleRowView>,
    repositories: Vec<RepoOption>,
    workflows: Vec<WorkflowOption>,
}

/// `GET /ui/schedules` — list schedules, with a create form for admins.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn list_schedules(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    // Page through every schedule: one page is 200, and a tenant may
    // hold more; the ones left out could not be seen, disabled or
    // deleted here, with nothing saying they existed.
    let mut raw_schedules = Vec::new();
    let mut after = None;
    loop {
        let page = state
            .api
            .schedules()
            .list(&auth, None, MAX_SCHEDULES_PAGE, after)
            .await?;
        let done = page.len() < usize::try_from(MAX_SCHEDULES_PAGE).unwrap_or(usize::MAX);
        after = page.last().map(|schedule| ScheduleListCursor {
            created_at: schedule.created_at,
            id: schedule.id,
        });
        raw_schedules.extend(page);
        if done {
            break;
        }
    }
    let repositories: Vec<RepoOption> = all_repositories(state.api.repositories(), &auth)
        .await?
        .into_iter()
        .map(|repo| RepoOption {
            id: repo.id.as_uuid(),
            label: format!("{}/{}", repo.owner, repo.name),
        })
        .collect();
    let workflows: Vec<WorkflowOption> = all_workflows(state.api.workflows(), &auth)
        .await?
        .into_iter()
        .map(|wf| WorkflowOption {
            id: wf.id.as_uuid(),
            name: wf.name,
        })
        .collect();
    let repo_labels: HashMap<Uuid, String> = repositories
        .iter()
        .map(|r| (r.id, r.label.clone()))
        .collect();
    let workflow_names: HashMap<Uuid, String> =
        workflows.iter().map(|w| (w.id, w.name.clone())).collect();
    let schedules = raw_schedules
        .into_iter()
        .map(|s| ScheduleRowView::from_schedule(s, &repo_labels, &workflow_names))
        .collect();
    render_html(&SchedulesTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        is_admin: auth.role.is_admin(),
        schedules,
        repositories,
        workflows,
    })
}

#[derive(Debug, Deserialize)]
pub struct ScheduleForm {
    pub csrf_token: String,
    #[serde(default)]
    pub repository_id: String,
    #[serde(default)]
    pub workflow_id: String,
    pub name: String,
    pub cron_expr: String,
    pub prompt: String,
    pub priority: WorkPriorityDto,
    pub overlap_policy: OverlapPolicyDto,
}

fn parse_required_uuid(raw: &str, field: &str) -> Result<Uuid, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::unprocessable(format!("{field} is required")));
    }
    Uuid::parse_str(trimmed).map_err(|_| ApiError::unprocessable(format!("invalid {field} UUID")))
}

/// `POST /ui/schedules` — create a schedule.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, validation, conflict, or store failure.
pub async fn create_schedule(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<ScheduleForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    auth.require_admin("creating schedules")?;
    let repository_id = parse_required_uuid(&form.repository_id, "repository_id")?;
    let workflow_id = parse_required_uuid(&form.workflow_id, "workflow_id")?;
    let spec = CreateScheduleRequest {
        repository_id,
        name: form.name,
        enabled: true,
        cron_expr: form.cron_expr,
        target_ref: "HEAD".to_owned(),
        prompt: form.prompt,
        workflow_id,
        verify_command: Vec::new(),
        limits: None,
        priority: form.priority,
        overlap_policy: form.overlap_policy,
        misfire_policy: factory_api::dto::MisfirePolicyDto::default(),
    }
    .into_domain()?;
    state.api.schedules().create(&auth, &spec).await?;
    Ok(Redirect::to("/ui/schedules").into_response())
}

#[derive(Debug, Deserialize)]
pub struct ScheduleEnabledForm {
    pub csrf_token: String,
    pub enabled: bool,
}

/// `POST /ui/schedules/{id}/enabled` — pause or resume a schedule.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, or store failure.
pub async fn set_schedule_enabled(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<ScheduleEnabledForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    let patch = SchedulePatch {
        enabled: Some(form.enabled),
        ..SchedulePatch::default()
    };
    state
        .api
        .schedules()
        .update(&auth, ScheduleId::from_uuid(id), &patch)
        .await?;
    Ok(Redirect::to("/ui/schedules").into_response())
}

#[derive(Debug, Deserialize)]
pub struct ScheduleUpdateForm {
    pub csrf_token: String,
    pub name: String,
    pub cron_expr: String,
    pub prompt: String,
    pub target_ref: String,
    pub priority: WorkPriorityDto,
    pub overlap_policy: OverlapPolicyDto,
    pub misfire_policy: MisfirePolicyDto,
    pub workflow_id: String,
}

/// `POST /ui/schedules/{id}/update` — edit a schedule.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, validation, or store failure.
pub async fn update_schedule(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<ScheduleUpdateForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    auth.require_admin("updating schedules")?;
    let workflow_id = parse_required_uuid(&form.workflow_id, "workflow_id")?;
    let patch = UpdateScheduleRequest {
        name: Some(form.name),
        enabled: None,
        cron_expr: Some(form.cron_expr),
        target_ref: Some(form.target_ref),
        prompt: Some(form.prompt),
        workflow_id: Some(workflow_id),
        verify_command: None,
        limits: None,
        priority: Some(form.priority),
        overlap_policy: Some(form.overlap_policy),
        misfire_policy: Some(form.misfire_policy),
    }
    .into_patch()?;
    state
        .api
        .schedules()
        .update(&auth, ScheduleId::from_uuid(id), &patch)
        .await?;
    Ok(Redirect::to("/ui/schedules").into_response())
}

/// `POST /ui/schedules/{id}/delete` — delete a schedule.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, or store failure.
pub async fn delete_schedule(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<super::work_items::CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .schedules()
        .delete(&auth, ScheduleId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/schedules").into_response())
}
