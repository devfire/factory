//! The browser half of connecting a GitHub App installation (issue #145): the
//! cookie + CSRF connect form, the install round trip and the callback. The flow is
//! `factory_api::forge_connect`, shared with
//! `POST /v1/forge/connections/authorize`.

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use factory_api::forge_connect;
use factory_core::identity::AuthContext;
use serde::Deserialize;

use crate::auth::{
    BrowserFlowState, callback_session, cookie_named, error_page, require_admin_form,
};
use crate::origin::{MaybeConnectInfo, connect_peer};

#[derive(Debug, Deserialize)]
pub struct ForgeConnectForm {
    csrf_token: String,
}

/// Marks a browser that left for GitHub's install page from Factory, so the
/// setup URL only starts a connect its user asked for: any site can link to it.
const INSTALL_COOKIE: &str = "factory_forge_install";
/// Long enough to choose repositories on GitHub.
const INSTALL_TTL_SECS: u32 = 3600;

#[derive(Debug, Deserialize)]
pub struct ForgeSetupQuery {
    setup_action: Option<String>,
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
struct ForgeRedirectTemplate {
    url: String,
}

fn go_to(url: String) -> Response {
    match (ForgeRedirectTemplate { url }).render() {
        Ok(body) => Html(body).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to render the page.",
        )
            .into_response(),
    }
}

/// Ties an install round trip to the person and workspace that began it.
fn install_marker(context: &AuthContext) -> String {
    format!("{}.{}", context.user_id, context.tenant_id)
}

fn install_cookie(value: &str, max_age: u32, secure: bool) -> String {
    // `Lax`: GitHub's redirect back is a cross-site top-level navigation.
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{INSTALL_COOKIE}={value}; Path=/auth/forge; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_attr}"
    )
}

/// `POST /auth/forge/github/install` — leaves for GitHub's install page.
pub(crate) async fn install(
    State(state): State<BrowserFlowState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<ForgeConnectForm>,
) -> Response {
    let context = match require_admin_form(
        &state.auth,
        &headers,
        &form.csrf_token,
        "installing the GitHub App",
    )
    .await
    {
        Ok(context) => context,
        Err(res) => return res,
    };
    let Some(forge) = state.api.forge.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "This deployment has no GitHub App configured.",
        )
            .into_response();
    };
    let secure = state
        .auth
        .origin_policy()
        .request_is_https(&headers, connect_peer(peer));
    let cookie = install_cookie(&install_marker(&context), INSTALL_TTL_SECS, secure);
    (
        [(header::SET_COOKIE, cookie)],
        go_to(forge.install_url().to_string()),
    )
        .into_response()
}

/// `GET /auth/forge/github/setup` — the App's setup URL, where GitHub returns
/// after an install. Starts the usual connect, which proves who administers the
/// account; GitHub's `installation_id` is never trusted. Anyone else landing
/// here gets the repositories page and its connect button.
pub(crate) async fn setup(
    State(state): State<BrowserFlowState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<ForgeSetupQuery>,
) -> Response {
    let repositories = || Redirect::to("/ui/repositories").into_response();
    // `request`: an organization member asked an owner; nothing is installed.
    if query.setup_action.as_deref() == Some("request") {
        return repositories();
    }
    let Ok(context) = callback_session(&state.auth, &headers).await else {
        return repositories();
    };
    if !context.role.is_admin()
        || cookie_named(&headers, INSTALL_COOKIE) != Some(install_marker(&context))
    {
        return repositories();
    }
    let authorization = match forge_connect::start(&state.api, &context).await {
        Ok(authorization) => authorization,
        Err(err) => return error_page(err),
    };
    let secure = state
        .auth
        .origin_policy()
        .request_is_https(&headers, connect_peer(peer));
    (
        [(header::SET_COOKIE, install_cookie("", 0, secure))],
        go_to(authorization.authorize_url),
    )
        .into_response()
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
    go_to(authorization.authorize_url)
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
