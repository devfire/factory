//! The browser half of remote MCP server OAuth: the cookie + CSRF connect form
//! and the callback. The flow is `factory_api::mcp_connect`, shared with
//! `POST /v1/mcp-servers/{id}/oauth/authorize`.

use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::mcp_connect;
use serde::Deserialize;
use uuid::Uuid;

use crate::connect_flow::{
    BrowserFlowState, ProviderCallback, authorize_handoff, callback_origin, callback_session,
    error_page, require_admin_form,
};
use crate::origin::MaybeConnectInfo;

#[derive(Debug, Deserialize)]
pub struct McpConnectForm {
    csrf_token: String,
}

/// `POST /auth/mcp/{id}/connect` — starts OAuth for an existing MCP server.
pub async fn connect(
    State(state): State<BrowserFlowState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<McpConnectForm>,
) -> Response {
    let context = match require_admin_form(
        &state.auth,
        &headers,
        &form.csrf_token,
        "connecting MCP servers",
    )
    .await
    {
        Ok(context) => context,
        Err(res) => return res,
    };
    let origin = match callback_origin(&state.api, &headers, peer) {
        Ok(origin) => origin,
        Err(res) => return res,
    };
    match mcp_connect::start(&state.api, &context, id, &origin).await {
        Ok(authorization) => authorize_handoff(&authorization.authorize_url),
        Err(err) => error_page(err),
    }
}

/// `GET /auth/mcp/callback?code&state` — finishes a flow as the browser
/// session, which must be the one that started it.
pub async fn callback(
    State(state): State<BrowserFlowState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<ProviderCallback>,
) -> Response {
    let context = match callback_session(&state.auth, &headers).await {
        Ok(context) => context,
        Err(res) => return res,
    };
    if let Some(refusal) = query.refusal_reply("/ui/mcp-servers") {
        return refusal;
    }
    let (code, oauth_state, iss) = match query.into_code_state_and_iss() {
        Ok(pair) => pair,
        Err(res) => return res,
    };
    // The redirect URI must match the one sent at authorize time.
    let origin = match callback_origin(&state.api, &headers, peer) {
        Ok(origin) => origin,
        Err(res) => return res,
    };
    match mcp_connect::complete(
        &state.api,
        &context,
        &code,
        &oauth_state,
        iss.as_deref(),
        &origin,
    )
    .await
    {
        Ok(()) => Redirect::to("/ui/mcp-servers").into_response(),
        Err(err) => error_page(err),
    }
}
