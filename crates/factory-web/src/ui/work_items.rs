//! Backlog / Work Items UI (`/ui/work-items*`), delegating strictly to
//! `state.api.work_items()`.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::WorkPriorityDto;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::WorkItemId;
use factory_core::intake::{WorkItem, WorkItemFilter, WorkItemPatch, WorkItemStatus, WorkPriority};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{
    TenantSwitcher, fmt_ts, https_url, render_html, require_csrf, tenant_switcher,
};
use crate::WebState;
use crate::auth::CsrfToken;

struct WorkItemRowView {
    id: Uuid,
    display_id: String,
    title: String,
    source_kind: &'static str,
    priority: &'static str,
    status: &'static str,
    status_class: &'static str,
    requested_by: String,
    run_id: Option<Uuid>,
    external_url: Option<String>,
    created: String,
    cancellable: bool,
    retryable: bool,
}

impl From<WorkItem> for WorkItemRowView {
    fn from(item: WorkItem) -> Self {
        let id = item.id.as_uuid();
        let display_id: String = id.to_string().chars().take(8).collect();
        let status_class = match item.status {
            WorkItemStatus::Running => "running",
            WorkItemStatus::WaitingApproval => "waiting",
            WorkItemStatus::Succeeded => "completed",
            WorkItemStatus::Failed | WorkItemStatus::TimedOut | WorkItemStatus::Declined => {
                "failed"
            }
            WorkItemStatus::PendingTriage | WorkItemStatus::Triaging | WorkItemStatus::Queued => {
                "pending"
            }
            WorkItemStatus::Cancelled => "cancelled",
        };
        let priority = match item.priority {
            WorkPriority::Low => "low",
            WorkPriority::Normal => "normal",
            WorkPriority::High => "high",
            WorkPriority::Urgent => "urgent",
        };
        Self {
            id,
            display_id,
            title: item.title,
            source_kind: item.source_kind.as_str(),
            priority,
            status: item.status.as_str(),
            status_class,
            requested_by: item.creator.login().to_owned(),
            run_id: item.run_id.map(|r| r.as_uuid()),
            external_url: item.external_url,
            created: fmt_ts(item.created_at),
            cancellable: item.status.is_cancellable(),
            retryable: item.status.is_retryable(),
        }
    }
}

#[derive(Template)]
#[template(path = "work_items.html")]
struct WorkItemsTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    items: Vec<WorkItemRowView>,
}

#[derive(Template)]
#[template(path = "work_item_detail.html")]
struct WorkItemDetailTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    item: WorkItemRowView,
    target_ref: String,
    prompt: String,
    status_detail: Option<String>,
    decline_reason: Option<String>,
    dispatch_attempts: u32,
    change_request_url: Option<String>,
}

/// What the backlog page lists and its live stream follows: active work only,
/// so finished items can never push queued work off the page. Dispatch order
/// comes from the store.
pub(crate) fn backlog_filter() -> WorkItemFilter {
    WorkItemFilter {
        statuses: WorkItemStatus::ACTIVE.to_vec(),
        limit: 100,
        ..WorkItemFilter::default()
    }
}

/// `GET /ui/work-items` — prioritised backlog list.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn list_work_items(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let items = state
        .api
        .work_items()
        .list(&auth, &backlog_filter())
        .await?
        .into_iter()
        .map(WorkItemRowView::from)
        .collect();
    render_html(&WorkItemsTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        items,
    })
}

/// `GET /ui/work-items/{id}` — work item detail.
///
/// # Errors
///
/// Returns `ApiError` on missing item or store failure.
pub async fn work_item_detail(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let item = state
        .api
        .work_items()
        .get(&auth, WorkItemId::from_uuid(id))
        .await?;
    let target_ref = item.target_ref.clone();
    let prompt = item.prompt.clone();
    let status_detail = item.status_detail.clone();
    let decline_reason = item.decline_reason.clone();
    let dispatch_attempts = item.dispatch_attempts;
    // The pull request lives on the linked run, not on the work item; a
    // missing/unvisible run simply leaves the page without the link.
    let change_request_url = match item.run_id {
        Some(run_id) => match state.api.runs().get(&auth, run_id).await {
            Ok(run) => https_url(run.change_request_url),
            Err(err) => {
                tracing::warn!(
                    work_item_id = %id,
                    run_id = %run_id,
                    error = %err.detail,
                    "failed to load run for work item pull request link"
                );
                None
            }
        },
        None => None,
    };
    render_html(&WorkItemDetailTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        item: WorkItemRowView::from(item),
        target_ref,
        prompt,
        status_detail,
        decline_reason,
        dispatch_attempts,
        change_request_url,
    })
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnlyForm {
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct PriorityForm {
    pub csrf_token: String,
    pub priority: WorkPriorityDto,
}

/// `POST /ui/work-items/{id}/cancel` — cancel a queued work item.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, conflict, or store failure.
pub async fn cancel_work_item(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .work_items()
        .cancel(&auth, WorkItemId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/work-items").into_response())
}

/// `POST /ui/work-items/{id}/retry` — retry a failed/cancelled work item.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, conflict, or store failure.
pub async fn retry_work_item(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .work_items()
        .retry(&auth, WorkItemId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/work-items").into_response())
}

/// `POST /ui/work-items/{id}/priority` — update a work item's priority.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, validation, authz, or store failure.
pub async fn update_work_item_priority(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<PriorityForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    let priority = form.priority.into();
    state
        .api
        .work_items()
        .update(
            &auth,
            WorkItemId::from_uuid(id),
            &WorkItemPatch {
                priority: Some(priority),
            },
        )
        .await?;
    Ok(Redirect::to(&format!("/ui/work-items/{id}")).into_response())
}
