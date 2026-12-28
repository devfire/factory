//! Registered repositories UI (`/ui/repositories*`): list what is registered,
//! and (admins only) pick from what the connected GitHub App installations
//! can reach. Picking registers the chosen names under default settings via
//! `RepositoryService::create_many`.

use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::dto::BulkCreateRepositoriesRequest;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::ids::{ForgeConnectionId, RepositoryId};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{
    TenantSwitcher, all_repositories, fmt_ts, render_html, require_csrf, tenant_switcher,
};
use super::work_items::CsrfOnlyForm;
use crate::WebState;
use crate::auth::CsrfToken;

struct ConnectionView {
    id: Uuid,
    label: String,
    selected: bool,
}

struct RegisteredView {
    id: Uuid,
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
    tenant_switcher: TenantSwitcher,
    is_admin: bool,
    connections: Vec<ConnectionView>,
    registered: Vec<RegisteredView>,
    available: Vec<AvailableView>,
    selected_connection: Option<Uuid>,
    can_discover: bool,
    app_configured: bool,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub connection: Option<Uuid>,
    /// Set by the page's live refetch, which swaps in only the registered and
    /// connected lists and so must not list the installation again.
    #[serde(default)]
    pub live: bool,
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
    let registered = all_repositories(state.api.repositories(), &auth)
        .await?
        .into_iter()
        .map(|repo| RegisteredView {
            id: repo.id.as_uuid(),
            label: format!("{}/{}", repo.owner, repo.name),
            created: fmt_ts(repo.created_at),
        })
        .collect::<Vec<_>>();
    let (available, can_discover) = match (is_admin, query.connection) {
        (true, Some(connection)) if !query.live => {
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
        tenant_switcher: tenant_switcher(&state, &auth).await,
        is_admin,
        connections,
        registered,
        available,
        selected_connection: query.connection,
        can_discover,
        app_configured: state.api.github_app_configured(),
    })
}

/// `POST /ui/repositories/connections/{id}/disconnect` — drops a connection
/// and its repositories (admin only, enforced by the store).
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, an unknown connection, or store failure.
pub async fn disconnect_connection(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .repositories()
        .disconnect(&auth, ForgeConnectionId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/repositories").into_response())
}

/// `POST /ui/repositories/{id}/remove` — deregisters one repository (admin
/// only, enforced by the store). Its connection stays.
///
/// # Errors
///
/// Returns `ApiError` on CSRF, authz, an unknown repository, or store failure.
pub async fn remove_repository(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .repositories()
        .delete(&auth, RepositoryId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/repositories").into_response())
}

/// The register form's body. Built from key/value pairs because the form
/// deserializer cannot collect repeated `names` checkboxes into a `Vec`.
#[derive(Debug, PartialEq, Eq)]
struct RegisterForm {
    csrf_token: Option<String>,
    connection_id: Uuid,
    names: Vec<String>,
}

impl RegisterForm {
    fn from_pairs(pairs: Vec<(String, String)>) -> Result<Self, ApiError> {
        let mut csrf_token = None;
        let mut connection_id = None;
        let mut names = Vec::new();
        for (key, value) in pairs {
            match key.as_str() {
                "csrf_token" => csrf_token = Some(value),
                "connection_id" => connection_id = Uuid::parse_str(&value).ok(),
                "names" => names.push(value),
                _ => {}
            }
        }
        Ok(Self {
            csrf_token,
            connection_id: connection_id
                .ok_or_else(|| ApiError::bad_request("connection_id must be a UUID"))?,
            names,
        })
    }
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
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, ApiError> {
    let form = RegisterForm::from_pairs(pairs)?;
    require_csrf(&csrf, form.csrf_token.as_deref())?;
    auth.require_admin("registering repositories")?;
    let connection_id = ForgeConnectionId::from_uuid(form.connection_id);
    if !form.names.is_empty() {
        // Same validation as POST /v1/repositories/bulk.
        let (_, names) = BulkCreateRepositoriesRequest {
            connection_id: form.connection_id,
            names: form.names,
        }
        .into_parts()?;
        state
            .api
            .repositories()
            .create_many(&auth, connection_id, names)
            .await?;
    }
    Ok(Redirect::to(&format!(
        "/ui/repositories?connection={}",
        form.connection_id
    ))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::FromRequest as _;

    #[tokio::test]
    async fn every_checked_repository_is_read_from_the_form_body() {
        let id = Uuid::new_v4();
        for names in [&[][..], &["factory"], &["factory", "docs"]] {
            let mut body = format!("csrf_token=t&connection_id={id}");
            for name in names {
                body.push_str("&names=");
                body.push_str(name);
            }
            let request = axum::http::Request::post("/ui/repositories")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .unwrap();
            let Form(pairs) = Form::<Vec<(String, String)>>::from_request(request, &())
                .await
                .unwrap();
            let form = RegisterForm::from_pairs(pairs).unwrap();
            assert_eq!(form.names, names);
            assert_eq!(form.connection_id, id);
        }
    }

    #[test]
    fn names_are_validated_like_the_bulk_endpoint() {
        let id = Uuid::new_v4();
        let request = |names: Vec<&str>| BulkCreateRepositoriesRequest {
            connection_id: id,
            names: names.iter().map(ToString::to_string).collect(),
        };
        assert!(request(vec!["factory"]).into_parts().is_ok());
        assert!(request(vec!["bad name"]).into_parts().is_err());
        assert!(request(vec![""]).into_parts().is_err());
    }
}
