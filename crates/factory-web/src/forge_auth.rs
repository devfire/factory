//! `GET /auth/forge/github/callback` (issue #145): where GitHub sends the
//! person connecting an App installation. The connect itself starts at
//! `POST /v1/forge/connections/authorize`; this only binds the answer to the
//! browser session and hands it to `factory_api::forge_connect`.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth::{BrowserFlowState, callback_session, error_page};

#[derive(Debug, Deserialize)]
pub struct ForgeCallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

fn text(status: StatusCode, body: String) -> Response {
    (status, body).into_response()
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
        Err(err) => error_page(err),
    }
}
