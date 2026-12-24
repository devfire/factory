//! Recurring schedules UI (`/ui/schedules*`), using the same request DTO
//! validation and `ScheduleService` as `/v1/schedules`.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::{CreateScheduleRequest, OverlapPolicyDto, WorkPriorityDto};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::ScheduleId;
use factory_core::intake::{MAX_SCHEDULES_PAGE, Schedule, SchedulePatch};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{fmt_ts, render_html, require_csrf};
use crate::WebState;
use crate::auth::CsrfToken;

struct ScheduleRowView {
    id: Uuid,
    name: String,
    cron_expr: String,
    enabled: bool,
    next_fire: String,
    last_fired: Option<String>,
    last_error: Option<String>,
}

impl From<Schedule> for ScheduleRowView {
    fn from(schedule: Schedule) -> Self {
        Self {
            id: schedule.id.as_uuid(),
            name: schedule.spec.name,
            cron_expr: schedule.spec.cron_expr,
            enabled: schedule.spec.enabled,
            next_fire: fmt_ts(schedule.next_fire_at),
            last_fired: schedule.last_fired_at.map(fmt_ts),
            last_error: schedule.last_error,
        }
    }
}

struct RepoOption {
    id: Uuid,
    label: String,
}

#[derive(Template)]
#[template(path = "schedules.html")]
struct SchedulesTemplate {
    csrf_token: String,
    is_admin: bool,
    schedules: Vec<ScheduleRowView>,
    repositories: Vec<RepoOption>,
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
    let schedules = state
        .api
        .schedules()
        .list(&auth, None, MAX_SCHEDULES_PAGE)
        .await?
        .into_iter()
        .map(ScheduleRowView::from)
        .collect();
    let repositories = state
        .api
        .repositories()
        .list(&auth, 200)
        .await?
        .into_iter()
        .map(|repo| RepoOption {
            id: repo.id.as_uuid(),
            label: format!("{}/{}", repo.owner, repo.name),
        })
        .collect();
    render_html(&SchedulesTemplate {
        csrf_token: csrf.0,
        is_admin: auth.role.is_admin(),
        schedules,
        repositories,
    })
}

#[derive(Debug, Deserialize)]
pub struct ScheduleForm {
    pub csrf_token: String,
    pub repository_id: Uuid,
    pub name: String,
    pub cron_expr: String,
    pub prompt: String,
    pub priority: WorkPriorityDto,
    pub overlap_policy: OverlapPolicyDto,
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
    let spec = CreateScheduleRequest {
        repository_id: form.repository_id,
        name: form.name,
        enabled: true,
        cron_expr: form.cron_expr,
        target_ref: "HEAD".to_owned(),
        prompt: form.prompt,
        workflow_id: None,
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
