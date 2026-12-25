//! The browser half of connecting a GitHub App installation (issue #145): the
//! cookie + CSRF connect form and the callback. The flow is
//! `factory_api::forge_connect`, shared with
//! `POST /v1/forge/connections/authorize`.

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use factory_api::forge_connect;
use serde::Deserialize;

use crate::auth::{BrowserFlowState, callback_session, error_page, require_admin_form};

#[derive(Debug, Deserialize)]
pub struct ForgeConnectForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ForgeCallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

/// Sends the browser on to GitHub. A page that navigates, not a `303`:
/// `form-action 'self'` also covers a form's redirects.
#[derive(Template)]
#[template(path = "forge_connect.html")]
struct ForgeConnectTemplate {
    authorize_url: String,
}

/// `POST /auth/forge/github/connect` — starts connecting App installations.
pub(crate) async fn connect(
    State(state): State<BrowserFlowState>,
    headers: HeaderMap,
    Form(form): Form<ForgeConnectForm>,
) -> Response {
    let context = match require_admin_form(
        &state.auth,
        &headers,
        &form.csrf_token,
        "connecting GitHub App installations",
    )
    .await
    {
        Ok(context) => context,
        Err(res) => return res,
    };
    let authorization = match forge_connect::start(&state.api, &context).await {
        Ok(authorization) => authorization,
        Err(err) => return error_page(err),
    };
    let page = ForgeConnectTemplate {
        authorize_url: authorization.authorize_url,
    };
    match page.render() {
        Ok(body) => Html(body).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to render the page.",
        )
            .into_response(),
    }
}

pub(crate) async fn callback(
    State(state): State<BrowserFlowState>,
    headers: HeaderMap,
    Query(query): Query<ForgeCallbackQuery>,
) -> Response {
    let context = match callback_session(&state.auth, &headers).await {
        Ok(context) => context,
        Err(res) => return res,
    };
    let (Some(code), Some(oauth_state)) = (query.code, query.state) else {
        return (StatusCode::BAD_REQUEST, "Missing code or state.").into_response();
    };
    match forge_connect::complete(&state.api, &context, &code, &oauth_state).await {
        // With one connection, go straight to picking its repositories.
        Ok(connections) => match connections.as_slice() {
            [only] => {
                Redirect::to(&format!("/ui/repositories?connection={}", only.id)).into_response()
            }
            _ => Redirect::to("/ui/repositories").into_response(),
        },
        Err(err) => error_page(err),
    }
}
