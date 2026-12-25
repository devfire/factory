//! The browser half of interactive LLM provider login: cookie + CSRF forms
//! that start a flow and the provider callback that finishes it. The flow is
//! `factory_api::llm_connect`, shared with `/v1/llm-providers/*`.

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::llm_connect::{self, LoginTarget};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::{
    BrowserFlowState, authorize_handoff, callback_session, error_page, require_admin_form,
    safe_next,
};
use crate::origin::{MaybeConnectInfo, connect_peer};

#[derive(Debug, Deserialize)]
pub struct LlmConnectForm {
    csrf_token: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LlmCallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

async fn start_login(
    state: &BrowserFlowState,
    peer: MaybeConnectInfo,
    headers: &HeaderMap,
    form: &LlmConnectForm,
    target: LoginTarget<'_>,
) -> Response {
    let context = match require_admin_form(
        &state.auth,
        headers,
        &form.csrf_token,
        "connecting LLM providers",
    )
    .await
    {
        Ok(context) => context,
        Err(res) => return res,
    };
    let Some(origin) = state
        .api
        .origin_policy()
        .callback_origin(headers, connect_peer(peer))
    else {
        return (StatusCode::BAD_REQUEST, "Cannot determine callback URL.").into_response();
    };
    let next = safe_next(form.next.as_deref());
    match llm_connect::start(&state.api, &context, target, &origin, next).await {
        Ok(authorization) => authorize_handoff(&authorization.authorize_url),
        Err(err) => error_page(err),
    }
}

/// `POST /auth/llm/{kind}/connect` — starts a provider login for a NEW
/// connection in the caller's tenant.
pub async fn connect(
    State(state): State<BrowserFlowState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Path(kind): Path<String>,
    Form(form): Form<LlmConnectForm>,
) -> Response {
    let target = LoginTarget::Connect { kind: &kind };
    start_login(&state, peer, &headers, &form, target).await
}

/// `POST /auth/llm/connections/{id}/relogin` — starts a provider login to
/// replace the stored credential of that exact connection.
pub async fn relogin(
    State(state): State<BrowserFlowState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<LlmConnectForm>,
) -> Response {
    let target = LoginTarget::Relogin { id };
    start_login(&state, peer, &headers, &form, target).await
}

/// `GET /auth/llm/{kind}/callback?code&state` — finishes a login as the
/// browser session, which must be the one that started it.
pub async fn callback(
    State(state): State<BrowserFlowState>,
    headers: HeaderMap,
    Path(kind): Path<String>,
    Query(query): Query<LlmCallbackQuery>,
) -> Response {
    let context = match callback_session(&state.auth, &headers).await {
        Ok(context) => context,
        Err(res) => return res,
    };
    let (Some(code), Some(oauth_state)) = (query.code, query.state) else {
        return (StatusCode::BAD_REQUEST, "Missing code or state.").into_response();
    };
    match llm_connect::complete(&state.api, &context, &kind, &code, &oauth_state).await {
        Ok(next) => Redirect::to(&safe_next(Some(&next))).into_response(),
        Err(err) => error_page(err),
    }
}
