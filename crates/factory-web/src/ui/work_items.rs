//! Backlog / Work Items UI (`/ui/work-items*`), delegating strictly to
//! `state.api.work_items()`.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::WorkPriorityDto;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::WorkItemId;
use factory_core::intake::{
    WorkItem, WorkItemFilter, WorkItemListCursor, WorkItemPatch, WorkItemStatus, WorkPriority,
};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{
    TenantSwitcher, fmt_ts, https_url, render_html, require_csrf, tenant_switcher,
};
use crate::WebState;
use crate::auth::CsrfToken;

// Four independent row actions the templates test separately; grouping
// them into an enum would only move the bools, not remove a state.
#[allow(clippy::struct_excessive_bools)]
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
    /// Whether the caller may mutate the item (requester/admin plus run access).
    may_modify: bool,
    /// Whether the item is still active (priority changes have no effect once finished).
    active: bool,
}

impl WorkItemRowView {
    fn from_item(item: WorkItem, may_modify: bool) -> Self {
        let active = item.status.is_active();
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
            may_modify,
            active,
        }
    }
}

#[derive(Template)]
#[template(path = "work_items.html")]
struct WorkItemsTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    items: Vec<WorkItemRowView>,
    /// Finished items (succeeded/failed/timed out/cancelled/declined):
    /// the active backlog alone would make a failed item unreachable
    /// except by typing its UUID, and its Retry button with it.
    finished_items: Vec<WorkItemRowView>,
    /// More finished items exist beyond the ones shown; the finished
    /// list is a recent window, unlike the full active backlog.
    finished_has_more: bool,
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
fn backlog_filter() -> WorkItemFilter {
    WorkItemFilter {
        statuses: WorkItemStatus::ACTIVE.to_vec(),
        limit: 100,
        ..WorkItemFilter::default()
    }
}

/// Recent finished work: the page's second list, so failed, timed-out and
/// cancelled items stay findable (and retryable) without pushing queued
/// work off the live backlog above them.
pub(crate) fn finished_filter() -> WorkItemFilter {
    WorkItemFilter {
        statuses: vec![
            WorkItemStatus::Succeeded,
            WorkItemStatus::Failed,
            WorkItemStatus::TimedOut,
            WorkItemStatus::Cancelled,
            WorkItemStatus::Declined,
        ],
        limit: 50,
        ..WorkItemFilter::default()
    }
}

/// Every item matching `filter`, paging past the single-page limit.
/// The active backlog is capped per tenant, so this stays bounded;
/// finished work is not read this way (see the caller).
async fn list_all_work_items(
    service: &factory_api::services::work_items::WorkItemService,
    auth: &AuthContext,
    filter: &WorkItemFilter,
) -> Result<Vec<WorkItem>, ApiError> {
    let page_size = usize::try_from(filter.limit).unwrap_or(usize::MAX);
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page_filter = WorkItemFilter {
            after,
            ..filter.clone()
        };
        let page = service.list(auth, &page_filter).await?;
        let done = page.len() < page_size;
        after = page.last().map(|item| WorkItemListCursor {
            priority: item.priority.as_score(),
            created_at: item.created_at,
            id: item.id,
        });
        all.extend(page);
        if done {
            return Ok(all);
        }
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
    let service = state.api.work_items();
    let mut items = Vec::new();
    for item in list_all_work_items(&service, &auth, &backlog_filter()).await? {
        let may_modify = service.may_modify(&auth, &item).await;
        items.push(WorkItemRowView::from_item(item, may_modify));
    }
    // Finished work is a recent window, not the whole history: read one
    // extra row so the page can say more exist instead of ending in
    // silence at the limit.
    let finished = finished_filter();
    let finished_limit = usize::try_from(finished.limit).unwrap_or(usize::MAX);
    let mut finished_probe = finished.clone();
    finished_probe.limit = finished.limit.saturating_add(1);
    let probed = service.list(&auth, &finished_probe).await?;
    let finished_has_more = probed.len() > finished_limit;
    let mut finished_items = Vec::new();
    for item in probed.into_iter().take(finished_limit) {
        let may_modify = service.may_modify(&auth, &item).await;
        finished_items.push(WorkItemRowView::from_item(item, may_modify));
    }
    render_html(&WorkItemsTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        items,
        finished_items,
        finished_has_more,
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
    let may_modify = state.api.work_items().may_modify(&auth, &item).await;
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
        item: WorkItemRowView::from_item(item, may_modify),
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
