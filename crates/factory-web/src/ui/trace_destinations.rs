//! Trace export settings (`/ui/trace-destinations*`), over the same service as
//! `/v1/trace-destinations`.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::TraceDestinationResponse;
use factory_api::error::ApiError;
use factory_api::services::trace_destinations::CreateDestination;
use factory_core::identity::AuthContext;
use factory_core::ids::TraceDestinationId;
use factory_core::trace::{TraceDestination, TraceDestinationPatch};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{TenantSwitcher, fmt_ts, render_html, require_csrf, tenant_switcher};
use super::work_items::CsrfOnlyForm;
use crate::WebState;
use crate::auth::CsrfToken;

const PAGE: &str = "/ui/trace-destinations";

struct DestinationView {
    id: Uuid,
    name: String,
    endpoint: String,
    capture_content: bool,
    enabled: bool,
    last_success: Option<String>,
    /// The last failure, when nothing succeeded after it.
    failing: Option<String>,
    dead_letters: u64,
    collector_config: String,
}

impl From<TraceDestination> for DestinationView {
    fn from(destination: TraceDestination) -> Self {
        let failing = match (destination.last_error_at, destination.last_success_at) {
            (Some(failed), succeeded) if succeeded.is_none_or(|at| at < failed) => destination
                .last_error
                .as_ref()
                .map(|error| format!("{error} ({})", fmt_ts(failed))),
            (Some(_) | None, _) => None,
        };
        let last_success = destination.last_success_at.map(fmt_ts);
        let response = TraceDestinationResponse::from(destination);
        Self {
            id: response.id,
            name: response.name,
            endpoint: response.endpoint,
            capture_content: response.capture_content,
            enabled: response.enabled,
            last_success,
            failing,
            dead_letters: response.dead_letters,
            collector_config: response.collector_config,
        }
    }
}

#[derive(Template)]
#[template(path = "trace_destinations.html")]
struct DestinationsTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    is_admin: bool,
    destinations: Vec<DestinationView>,
    /// Why no destination can be added, if none can.
    unavailable: Option<String>,
}

/// `GET /ui/trace-destinations`: destinations and delivery health, with a
/// create form for admins.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn list_trace_destinations(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let service = state.api.trace_destinations();
    let destinations = service.list(&auth).await?;
    render_html(&DestinationsTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        is_admin: auth.role.is_admin(),
        destinations: destinations.into_iter().map(Into::into).collect(),
        unavailable: service.issuer().err().map(|error| error.detail),
    })
}

#[derive(Debug, Deserialize)]
pub struct DestinationForm {
    pub csrf_token: String,
    pub name: String,
    pub endpoint: String,
    /// Present when the box is ticked.
    pub capture_content: Option<String>,
}

/// `POST /ui/trace-destinations`: add a destination.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, validation, conflict, or store failure.
pub async fn create_trace_destination(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<DestinationForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .trace_destinations()
        .create(
            &auth,
            CreateDestination {
                name: form.name,
                endpoint: form.endpoint,
                capture_content: form.capture_content.is_some(),
                enabled: true,
            },
        )
        .await?;
    Ok(Redirect::to(PAGE).into_response())
}

#[derive(Debug, Deserialize)]
pub struct DestinationUpdateForm {
    pub csrf_token: String,
    pub enabled: Option<bool>,
    pub capture_content: Option<bool>,
}

/// `POST /ui/trace-destinations/{id}/update`: pause, resume, or change what is
/// captured.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, or store failure.
pub async fn update_trace_destination(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<DestinationUpdateForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .trace_destinations()
        .update(
            &auth,
            TraceDestinationId::from_uuid(id),
            TraceDestinationPatch {
                name: None,
                capture_content: form.capture_content,
                enabled: form.enabled,
            },
        )
        .await?;
    Ok(Redirect::to(PAGE).into_response())
}

/// `POST /ui/trace-destinations/{id}/delete`.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, or store failure.
pub async fn delete_trace_destination(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .trace_destinations()
        .delete(&auth, TraceDestinationId::from_uuid(id))
        .await?;
    Ok(Redirect::to(PAGE).into_response())
}

/// `POST /ui/trace-destinations/{id}/requeue`: send the dead letters again.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, or store failure.
pub async fn requeue_trace_exports(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .trace_destinations()
        .requeue(&auth, TraceDestinationId::from_uuid(id))
        .await?;
    Ok(Redirect::to(PAGE).into_response())
}
