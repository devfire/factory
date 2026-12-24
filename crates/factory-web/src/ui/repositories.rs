//! Registered repositories UI (`/ui/repositories*`): list what is registered,
//! and (admins only) pick from what the connected GitHub App installations
//! can reach. Picking registers the chosen names under default settings via
//! `RepositoryService::create_many`.

use askama::Template;
use axum::extract::{Extension, Form, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::ForgeConnectionId;
use serde::Deserialize;
use uuid::Uuid;

use super::common::{fmt_ts, render_html, require_csrf};
use crate::WebState;
use crate::auth::CsrfToken;

struct ConnectionView {
    id: Uuid,
    label: String,
    selected: bool,
}

struct RegisteredView {
    label: String,
    created: String,
}

struct AvailableView {
    name: String,
    label: String,
}

#[derive(Template)]
#[template(path = "repositories.html")]
struct RepositoriesTemplate {
    csrf_token: String,
    is_admin: bool,
    connections: Vec<ConnectionView>,
    registered: Vec<RegisteredView>,
    available: Vec<AvailableView>,
    selected_connection: Option<Uuid>,
    can_discover: bool,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub connection: Option<Uuid>,
}

/// `GET /ui/repositories` — registered repositories, connections, and the
/// discover-and-pick list for the selected connection.
///
/// # Errors
///
/// Returns `ApiError` on store or forge failure.
pub async fn list_repositories(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Query(query): Query<ListQuery>,
) -> Result<Response, ApiError> {
    let is_admin = auth.role.is_admin();
    let connections = state
        .api
        .repositories()
        .list_connections(&auth)
        .await?
        .into_iter()
        .map(|connection| ConnectionView {
            id: connection.id.as_uuid(),
            label: connection.account_login,
            selected: query.connection == Some(connection.id.as_uuid()),
        })
        .collect::<Vec<_>>();
    let registered = state
        .api
        .repositories()
        .list(&auth, 200)
        .await?
        .into_iter()
        .map(|repo| RegisteredView {
            label: format!("{}/{}", repo.owner, repo.name),
            created: fmt_ts(repo.created_at),
        })
        .collect::<Vec<_>>();
    let (available, can_discover) = match (is_admin, query.connection) {
        (true, Some(connection)) => {
            let available = state
                .api
                .repositories()
                .available_repositories(&auth, ForgeConnectionId::from_uuid(connection))
                .await?
                .into_iter()
                .map(|repo| AvailableView {
                    name: repo.name.clone(),
                    label: format!("{}/{}", repo.owner, repo.name),
                })
                .collect::<Vec<_>>();
            (available, true)
        }
        _ => (Vec::new(), false),
    };
    render_html(&RepositoriesTemplate {
        csrf_token: csrf.0,
        is_admin,
        connections,
        registered,
        available,
        selected_connection: query.connection,
        can_discover,
    })
}

#[derive(Debug, Deserialize)]
pub struct RegisterForm {
    pub csrf_token: String,
    pub connection_id: Uuid,
    #[serde(default)]
    pub names: Vec<String>,
}

/// `POST /ui/repositories` — bulk-register checked names (admin only).
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, validation, or store failure.
pub async fn register_repositories(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<RegisterForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    auth.require_admin("registering repositories")?;
    let connection_id = ForgeConnectionId::from_uuid(form.connection_id);
    if !form.names.is_empty() {
        state
            .api
            .repositories()
            .create_many(&auth, connection_id, form.names)
            .await?;
    }
    Ok(Redirect::to(&format!(
        "/ui/repositories?connection={}",
        form.connection_id
    ))
    .into_response())
}
