//! `GET /auth/forge/github/callback` (issue #145): where GitHub sends the
//! person connecting an App installation. The connect itself starts at
//! `POST /v1/forge/connections/authorize`; this only binds the answer to the
//! browser session and hands it to `factory_api::forge_connect`.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use factory_api::ApiState;
use serde::Deserialize;

use crate::auth::{AuthState, authenticate_request};

#[derive(Debug, Deserialize)]
pub struct ForgeCallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ForgeCallbackState {
    pub(crate) auth: AuthState,
    pub(crate) api: ApiState,
}

fn text(status: StatusCode, body: String) -> Response {
    (status, body).into_response()
}

pub(crate) async fn callback(
    State(state): State<ForgeCallbackState>,
    headers: HeaderMap,
    Query(query): Query<ForgeCallbackQuery>,
) -> Response {
    // Checked before the state is consumed, so signing in and reopening the
    // link still works.
    let Some((context, _)) = authenticate_request(&headers, &state.auth).await else {
        return text(
            StatusCode::UNAUTHORIZED,
            "Sign in to Factory as the user who started this connect, then open the link again."
                .to_owned(),
        );
    };
    let (Some(code), Some(oauth_state)) = (query.code, query.state) else {
        return text(StatusCode::BAD_REQUEST, "Missing code or state.".to_owned());
    };
    match factory_api::forge_connect::complete(&state.api, &context, &code, &oauth_state).await {
        Ok(connection) => text(
            StatusCode::OK,
            format!(
                "Connected the GitHub App installation of {}. Register repositories with \
                 `factory repo add --connection {}`.",
                connection.account_login, connection.id
            ),
        ),
        Err(err) => text(err.status, err.detail),
    }
}
