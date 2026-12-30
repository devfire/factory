//! The browser half of interactive LLM provider login: cookie + CSRF forms
//! that start a flow and the provider callback that finishes it. The flow is
//! `factory_api::llm_connect`, shared with `/v1/llm-providers/*`.

use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::llm_connect::{self, LoginTarget};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::safe_next;
use crate::connect_flow::{
    BrowserFlowState, ProviderCallback, authorize_handoff, callback_origin, callback_session,
    error_page, require_admin_form,
};
use crate::origin::MaybeConnectInfo;

#[derive(Debug, Deserialize)]
pub struct LlmConnectForm {
    csrf_token: String,
    #[serde(default)]
    next: Option<String>,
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
    let origin = match callback_origin(&state.api, headers, peer) {
        Ok(origin) => origin,
        Err(res) => return res,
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
    Query(query): Query<ProviderCallback>,
) -> Response {
    let context = match callback_session(&state.auth, &headers).await {
        Ok(context) => context,
        Err(res) => return res,
    };
    if let Some(refusal) = query.refusal_reply("/ui/llm-providers") {
        return refusal;
    }
    let (code, oauth_state) = match query.into_code_and_state() {
        Ok(pair) => pair,
        Err(res) => return res,
    };
    match llm_connect::complete(&state.api, &context, &kind, &code, &oauth_state).await {
        Ok(next) => Redirect::to(&safe_next(Some(&next))).into_response(),
        Err(err) => error_page(err),
    }
}
