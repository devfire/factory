//! Browser GitHub OAuth flow and device-flow approval page
//! (spec-multi-tenancy-identity, phase 1). Cookie/session plumbing shared with
//! the UI lives in [`crate::auth`]; the machine endpoints and the device-code
//! state machine live in `factory-api`.

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use factory_core::identity::{NewAuthRequest, SessionKind};
use secrecy::ExposeSecret;
use serde::Deserialize;

use crate::auth::{
    AUTH_REQUEST_TTL_SECS, AuthState, LoginError, append_cookie, authenticate_request,
    authenticate_request_full, clear_state_cookie_value, csrf_token_for, render_login, safe_next,
    session_store_unavailable, start_session, state_cookie_value, tokens_match,
    verify_state_cookie,
};
use crate::origin::{MaybeConnectInfo, connect_peer};
use factory_api::auth::hash_session_token;
use factory_api::auth_service::AuthError;
use factory_api::pkce::Pkce;

#[derive(Debug, Deserialize)]
pub struct NextQuery {
    next: Option<String>,
}

/// `GET /auth/github` — starts the browser OAuth flow: persists an auth
/// request (state hash, plaintext PKCE verifier, sanitized `next`) and
/// redirects to the provider authorize URL with the state cookie planted.
pub async fn github_authorize(
    State(auth): State<AuthState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<NextQuery>,
) -> Response {
    let Some(identity_provider) = auth.identity_provider.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "GitHub sign-in is not configured.",
        )
            .into_response();
    };
    let next = safe_next(query.next.as_deref());
    let now = auth.clock.now();
    let Some(expires_at) = now.checked_add_signed(chrono::Duration::seconds(AUTH_REQUEST_TTL_SECS))
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Session expiry out of range.",
        )
            .into_response();
    };
    let pkce = Pkce::generate();
    let request = NewAuthRequest {
        state_sha256: pkce.state_sha256,
        code_verifier: pkce.verifier,
        next,
        expires_at,
        created_at: now,
    };
    if let Err(err) = auth.identity_store.create_auth_request(&request).await {
        tracing::error!(error = %err, "failed to persist oauth auth request");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Unable to start sign-in; try again.",
        )
            .into_response();
    }
    let url = identity_provider.authorize_url(&pkce.state, &pkce.challenge);
    let mut res = Redirect::to(url.as_str()).into_response();
    append_cookie(
        &mut res,
        &state_cookie_value(
            &pkce.state,
            auth.origin_policy()
                .request_is_https(&headers, connect_peer(peer)),
        ),
    );
    res
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    #[allow(dead_code)]
    error: Option<String>,
}

/// `GET /auth/github/callback` — verifies state (constant-time, before any
/// lookup: this blocks login CSRF), consumes the auth request in its own
/// short store call, then authenticates with the provider (no DB connection
/// is held across the outbound call), checks the allowlist, syncs
/// memberships, and plants a browser session cookie.
pub async fn github_callback(
    State(auth): State<AuthState>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(identity_provider) = auth.identity_provider.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "GitHub sign-in is not configured.",
        )
            .into_response();
    };
    let peer = connect_peer(peer);
    let secure = auth.origin_policy().request_is_https(&headers, peer);
    let login_error = |status: StatusCode| {
        let mut res = render_login(&auth, &headers, peer, LoginError::Github, "/ui", status);
        append_cookie(&mut res, &clear_state_cookie_value(secure));
        res
    };
    let (code, query_state) = match verify_state_cookie(&headers, query.code, query.state) {
        Ok(pair) => pair,
        Err(reason) => {
            tracing::warn!(reason, "github callback state check failed");
            return login_error(StatusCode::BAD_REQUEST);
        }
    };
    let now = auth.clock.now();
    // Consume first (DELETE ... RETURNING in the store): single-use, so a
    // callback cannot be replayed even if authentication later fails.
    let consumed = match auth
        .identity_store
        .consume_auth_request(&hash_session_token(&query_state), now)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            tracing::warn!("github callback state unknown or expired");
            return login_error(StatusCode::BAD_REQUEST);
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to consume oauth auth request");
            return login_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let authenticated = match identity_provider
        .authenticate(&code, consumed.code_verifier.expose_secret())
        .await
    {
        Ok(a) => a,
        Err(err) => {
            tracing::warn!(error = %err, "oauth authenticate failed");
            return login_error(StatusCode::UNAUTHORIZED);
        }
    };
    if !auth
        .allowlist
        .admits(&authenticated.identity.subject, &authenticated.memberships)
    {
        return (
            StatusCode::FORBIDDEN,
            "This GitHub account is not admitted to this Factory deployment.",
        )
            .into_response();
    }
    let groups = auth.allowlist.admitted_groups(&authenticated.memberships);
    let outcome = match auth
        .identity_store
        .sync_login(
            identity_provider.kind().as_str(),
            &authenticated.identity,
            &groups,
            now,
        )
        .await
    {
        Ok(o) => o,
        Err(err) => {
            tracing::error!(error = %err, "membership sync failed");
            return login_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let session = match auth
        .service()
        .create_session(
            outcome.user_id,
            outcome.personal_tenant_id,
            SessionKind::Browser,
        )
        .await
    {
        Ok(session) => session,
        Err(err) => {
            tracing::error!(error = %err, "failed to persist browser session");
            return login_error(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    let mut res = start_session(&session, secure, &safe_next(Some(&consumed.next)));
    append_cookie(&mut res, &clear_state_cookie_value(secure));
    res
}

/// One tenant `<option>` on the device approval page.
struct DeviceTenantOption {
    slug: String,
    label: String,
}

#[derive(Template)]
#[template(path = "device.html")]
struct DeviceTemplate {
    csrf: String,
    user_code: String,
    tenants: Vec<DeviceTenantOption>,
}

#[derive(Template)]
#[template(path = "device_approved.html")]
struct DeviceApprovedTemplate;

#[derive(Debug, Deserialize)]
pub struct DevicePageQuery {
    user_code: Option<String>,
}

/// `GET /auth/device` — browser approval page for the device flow (cookie auth).
pub async fn device_page(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<DevicePageQuery>,
) -> Response {
    let resolved = match authenticate_request(&headers, &auth).await {
        Ok(resolved) => resolved,
        Err(err) => return session_store_unavailable(&err),
    };
    let Some((context, seed)) = resolved else {
        // Preserve the approval destination (incl. the CLI's user code)
        // through sign-in; dropping it stranded approved logins on `/ui`.
        let destination = match query.user_code.as_deref() {
            Some(code)
                if !code.is_empty()
                    && code.len() <= 16
                    && code.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                format!("/auth/device?user_code={code}")
            }
            _ => "/auth/device".to_owned(),
        };
        return Redirect::to(&format!(
            "/ui/login?next={}",
            factory_core::percent_encoding::encode_rfc3986(destination.as_bytes())
        ))
        .into_response();
    };
    // A store failure here is not "no memberships": rendering the empty
    // list would tell the user they have nowhere to approve into.
    let tenants = match auth.identity_store.list_user_tenants(context.user_id).await {
        Ok(tenants) => tenants,
        Err(err) => return session_store_unavailable(&err),
    };
    let template = DeviceTemplate {
        csrf: csrf_token_for(&seed),
        user_code: query.user_code.as_deref().unwrap_or_default().to_owned(),
        tenants: tenants
            .iter()
            .map(|t| DeviceTenantOption {
                slug: t.slug.clone(),
                label: format!("{} ({})", t.display_name, t.role.as_str()),
            })
            .collect(),
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to render device approval page");
            (StatusCode::INTERNAL_SERVER_ERROR, "device page failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DeviceApproveForm {
    user_code: String,
    tenant: String,
    #[serde(default)]
    csrf_token: String,
}

/// `POST /auth/device/approve` — marks the device code authorized by the
/// signed-in user in the chosen tenant. No session is minted here.
pub async fn device_approve(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Form(form): Form<DeviceApproveForm>,
) -> Response {
    let resolved = match authenticate_request_full(&headers, &auth).await {
        Ok(resolved) => resolved,
        Err(err) => return session_store_unavailable(&err),
    };
    let Some((record, seed)) = resolved else {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    };
    let context = record.context();
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    match auth
        .service()
        .authorize_device_code(
            context.user_id,
            &form.tenant,
            &form.user_code,
            record.expires_at,
        )
        .await
    {
        Ok(()) => match DeviceApprovedTemplate.render() {
            Ok(html) => Html(html).into_response(),
            Err(err) => {
                tracing::error!(error = %err, "failed to render device approved page");
                (StatusCode::INTERNAL_SERVER_ERROR, "approval failed").into_response()
            }
        },
        Err(AuthError::TenantNotFound) => {
            (StatusCode::BAD_REQUEST, "unknown tenant").into_response()
        }
        Err(err @ AuthError::InvalidUserCode) => {
            (StatusCode::BAD_REQUEST, err.to_string()).into_response()
        }
        Err(err) => {
            tracing::error!(
                user_id = %context.user_id,
                error = %err,
                "device_approve authorize_device_code failed"
            );
            (StatusCode::INTERNAL_SERVER_ERROR, "approval failed").into_response()
        }
    }
}
