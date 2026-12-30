//! What the browser connect flows (LLM, MCP, forge) share: the connect-form
//! gate, the callback's session and parameters, and the hand-off to the
//! provider.

use askama::Template;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use factory_api::ApiState;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use serde::Deserialize;
use url::Url;

use crate::auth::{
    AuthState, authenticate_request, csrf_token_for, session_store_unavailable, tokens_match,
};
use crate::origin::{MaybeConnectInfo, connect_peer};

/// State of the browser half of a connect flow that `factory-api` runs.
#[derive(Clone)]
pub struct BrowserFlowState {
    pub auth: AuthState,
    pub api: ApiState,
}

/// A failed flow as the browser shows it.
pub(crate) fn error_page(err: ApiError) -> Response {
    (err.status, err.detail).into_response()
}

/// Gate of a connect form: live session, its CSRF token, tenant admin.
pub(crate) async fn require_admin_form(
    auth: &AuthState,
    headers: &HeaderMap,
    csrf_token: &str,
    action: &str,
) -> Result<AuthContext, Response> {
    let resolved = match authenticate_request(headers, auth).await {
        Ok(resolved) => resolved,
        Err(err) => return Err(session_store_unavailable(&err)),
    };
    let Some((context, seed)) = resolved else {
        return Err((StatusCode::UNAUTHORIZED, "Unauthorized").into_response());
    };
    if !tokens_match(&csrf_token_for(&seed), csrf_token) {
        return Err((StatusCode::FORBIDDEN, "CSRF validation failed.").into_response());
    }
    context
        .require_admin(action)
        .map_err(|_| (StatusCode::FORBIDDEN, "Tenant admin role required.").into_response())?;
    Ok(context)
}

/// The session a provider callback acts as. Checked before the state is
/// consumed, so signing in and reopening the link still works.
pub(crate) async fn callback_session(
    auth: &AuthState,
    headers: &HeaderMap,
) -> Result<AuthContext, Response> {
    match authenticate_request(headers, auth).await {
        Ok(Some((context, _))) => Ok(context),
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            "Sign in to Factory as the user who started this connect, then open the link \
             again.",
        )
            .into_response()),
        Err(err) => Err(session_store_unavailable(&err)),
    }
}

/// How much of a provider's refusal text one log line or page may carry:
/// it is provider-controlled input shown to the user, never copied whole.
const MAX_REFUSAL_TEXT_CHARS: usize = 200;

fn bounded_refusal_text(value: &str) -> String {
    value.chars().take(MAX_REFUSAL_TEXT_CHARS).collect()
}

/// The query of a provider callback.
#[derive(Debug, Deserialize)]
pub struct ProviderCallback {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    /// OAuth error params (RFC 6749 §4.1.2.1): present when the user
    /// declined at the consent screen or the provider refused. The old
    /// code read only `code`/`state`/`iss`, so a decline surfaced as
    /// "Missing code or state." with no reason and no way back.
    error: Option<String>,
    error_description: Option<String>,
}

impl ProviderCallback {
    /// A refusal reply when the provider sent an `error` param: logged
    /// (bounded) and shown as a page that names the reason and links back
    /// to the list the flow came from.
    pub(crate) fn refusal_reply(&self, back_href: &str) -> Option<Response> {
        let error = self.error.as_deref().filter(|error| !error.is_empty())?;
        let description = self.error_description.as_deref().unwrap_or_default();
        tracing::warn!(
            provider_error = %bounded_refusal_text(error),
            provider_error_description = %bounded_refusal_text(description),
            "provider refused the connect flow"
        );
        let detail = if description.trim().is_empty() {
            format!(
                "The provider refused the connection ({error}) or you cancelled. \
                 Nothing was connected."
            )
        } else {
            format!(
                "The provider refused the connection ({error}): {} \
                 Nothing was connected.",
                bounded_refusal_text(description)
            )
        };
        Some(crate::middleware::render_error_page(
            StatusCode::BAD_REQUEST,
            "Connection not completed".to_owned(),
            detail,
            Some(back_href.to_owned()),
        ))
    }
}

impl ProviderCallback {
    /// The `(code, state)` pair, both of which a callback must carry.
    pub(crate) fn into_code_and_state(self) -> Result<(String, String), Response> {
        let (Some(code), Some(state)) = (self.code, self.state) else {
            return Err((StatusCode::BAD_REQUEST, "Missing code or state.").into_response());
        };
        Ok((code, state))
    }

    /// The `(code, state, iss)` triple for flows that verify the responding
    /// authorization server (RFC 9207; issue #309).
    pub(crate) fn into_code_state_and_iss(
        self,
    ) -> Result<(String, String, Option<String>), Response> {
        let (Some(code), Some(state)) = (self.code, self.state) else {
            return Err((StatusCode::BAD_REQUEST, "Missing code or state.").into_response());
        };
        Ok((code, state, self.iss))
    }
}

/// The origin a provider must send this browser back to.
pub(crate) fn callback_origin(
    api: &ApiState,
    headers: &HeaderMap,
    peer: MaybeConnectInfo,
) -> Result<Url, Response> {
    api.origin_policy()
        .callback_origin(headers, connect_peer(peer))
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "Cannot determine callback URL.").into_response())
}

/// Sends the browser on to a provider authorize page. A page that
/// navigates, not a `303`: `form-action 'self'` also covers a form
/// redirect, so a cross-origin redirect after a connect form can be
/// blocked on non-loopback hosts (issue #258).
#[derive(Template)]
#[template(path = "authorize_handoff.html")]
struct AuthorizeHandoffTemplate {
    url: String,
}

pub(crate) fn authorize_handoff(authorize_url: &str) -> Response {
    // The URL lands in an `href` and a meta refresh: only http(s) may
    // navigate there. HTML escaping alone would let a `javascript:` URL
    // through.
    let Ok(url) = Url::parse(authorize_url) else {
        return (StatusCode::BAD_GATEWAY, "Invalid authorization URL.").into_response();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return (StatusCode::BAD_GATEWAY, "Invalid authorization URL.").into_response();
    }
    match (AuthorizeHandoffTemplate {
        url: authorize_url.to_owned(),
    })
    .render()
    {
        Ok(body) => Html(body).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to render the page.",
        )
            .into_response(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::http::header;

    use super::*;

    #[tokio::test]
    async fn authorize_handoff_renders_a_navigation_page_not_a_redirect() {
        let res = authorize_handoff("https://provider.example/authorize?state=abc");
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get(header::LOCATION).is_none());
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.contains("href=\"https://provider.example/authorize?state=abc\""));
    }

    #[test]
    fn authorize_handoff_rejects_a_non_http_url() {
        let res = authorize_handoff("javascript:alert(1)");
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    }
}
