//! Browser GitHub OAuth flow, CLI device flow, tenant switch, and CLI
//! logout (spec-multi-tenancy-identity, phase 1). Cookie/session plumbing
//! shared with the UI lives in [`crate::auth`].

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use factory_core::identity::{DevicePoll, NewAuthRequest, NewDeviceCode, NewSession, SessionKind};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::auth::{
    AUTH_REQUEST_TTL_SECS, AuthState, DEVICE_CODE_INTERVAL_SECS, DEVICE_CODE_TTL_SECS,
    SESSION_MAX_AGE_SECS, STATE_COOKIE, append_cookie, authenticate_any, authenticate_request,
    clear_state_cookie_value, cookie_named, cookie_session_id, csrf_token_for, mint_session_id,
    render_login, request_is_https, safe_next, session_cookie_value, state_cookie_value,
    tokens_match,
};
use factory_api::auth::{extract_bearer_token, hash_session_token};

fn session_expiry(now: chrono::DateTime<chrono::Utc>) -> Option<chrono::DateTime<chrono::Utc>> {
    now.checked_add_signed(chrono::Duration::seconds(i64::from(SESSION_MAX_AGE_SECS)))
}

#[derive(Debug, Deserialize)]
pub struct NextQuery {
    next: Option<String>,
}

/// `GET /auth/github` — starts the browser OAuth flow: persists an auth
/// request (state hash, plaintext PKCE verifier, sanitized `next`) and
/// redirects to the provider authorize URL with the state cookie planted.
pub async fn github_authorize(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<NextQuery>,
) -> Response {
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
    let state = mint_session_id();
    let verifier = mint_session_id();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let request = NewAuthRequest {
        state_sha256: hash_session_token(&state),
        code_verifier: verifier,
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
    let url = auth.identity_provider.authorize_url(&state, &challenge);
    let mut res = Redirect::to(url.as_str()).into_response();
    append_cookie(
        &mut res,
        &state_cookie_value(&state, request_is_https(&headers)),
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
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let secure = request_is_https(&headers);
    let login_error = |status: StatusCode| {
        let mut res = render_login(true, "/ui", status);
        append_cookie(&mut res, &clear_state_cookie_value(secure));
        res
    };
    let (Some(code), Some(query_state)) = (query.code, query.state) else {
        tracing::warn!("github callback missing code/state (provider error redirect?)");
        return login_error(StatusCode::BAD_REQUEST);
    };
    let Some(cookie_state) = cookie_named(&headers, STATE_COOKIE) else {
        // Host-only cookie: absent when the flow started on a different host
        // alias than the registered callback (e.g. `localhost` vs `127.0.0.1`).
        tracing::warn!("github callback without state cookie (host alias mismatch?)");
        return login_error(StatusCode::BAD_REQUEST);
    };
    if !tokens_match(&cookie_state, &query_state) {
        tracing::warn!("github callback state mismatch");
        return login_error(StatusCode::BAD_REQUEST);
    }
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
    let authenticated = match auth
        .identity_provider
        .authenticate(&code, &consumed.code_verifier)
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
            auth.identity_provider.kind().as_str(),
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
    let Some(expires_at) = session_expiry(now) else {
        return login_error(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let session_id = mint_session_id();
    let new_session = NewSession {
        token_sha256: hash_session_token(&session_id),
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        kind: SessionKind::Browser,
        expires_at,
        created_at: now,
    };
    if let Err(err) = auth.identity_store.create_session(&new_session).await {
        tracing::error!(error = %err, "failed to persist browser session");
        return login_error(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut res = Redirect::to(&safe_next(Some(&consumed.next))).into_response();
    append_cookie(
        &mut res,
        &session_cookie_value(&session_id, secure, Some(SESSION_MAX_AGE_SECS)),
    );
    append_cookie(&mut res, &clear_state_cookie_value(secure));
    res
}

const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn mint_user_code() -> String {
    let digest = Sha256::digest(uuid::Uuid::new_v4().as_bytes());
    digest
        .iter()
        .take(8)
        .map(|b| {
            USER_CODE_ALPHABET
                .get(usize::from(*b) % USER_CODE_ALPHABET.len())
                .copied()
                .unwrap_or(b'Z') as char
        })
        .collect()
}

fn device_error(status: StatusCode, error: &str) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

/// `POST /auth/device/code` — issues a device+user code pair (RFC 8628 §3.1).
/// Rate-limited by the login throttle in the router (per-IP), unlike polling.
pub async fn device_code(State(auth): State<AuthState>) -> Response {
    let now = auth.clock.now();
    let Some(expires_at) = now.checked_add_signed(chrono::Duration::seconds(DEVICE_CODE_TTL_SECS))
    else {
        return device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let device_code = mint_session_id();
    for _ in 0..5 {
        let user_code = mint_user_code();
        let request = NewDeviceCode {
            device_code_sha256: hash_session_token(&device_code),
            user_code: user_code.clone(),
            expires_at,
            created_at: now,
            next_poll_at: now,
            interval_secs: DEVICE_CODE_INTERVAL_SECS,
        };
        match auth.identity_store.create_device_code(&request).await {
            Ok(()) => {
                return Json(serde_json::json!({
                    "device_code": device_code,
                    "user_code": user_code,
                    "verification_uri": "/auth/device",
                    "expires_in": DEVICE_CODE_TTL_SECS,
                    "interval": DEVICE_CODE_INTERVAL_SECS,
                }))
                .into_response();
            }
            Err(err) => tracing::debug!(error = %err, "device code create retry"),
        }
    }
    device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
}

#[derive(Debug, Deserialize)]
pub struct DeviceTokenForm {
    device_code: String,
}

/// `POST /auth/device/token` — RFC 8628 §3.4 (`device_code` in the body, never
/// a query string). The raw session token is returned exactly once, on the
/// first poll after browser approval; repeats get `410`.
pub async fn device_token(
    State(auth): State<AuthState>,
    axum::Json(form): axum::Json<DeviceTokenForm>,
) -> Response {
    let now = auth.clock.now();
    let Some(expires_at) = session_expiry(now) else {
        return device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let raw_token = mint_session_id();
    // user/tenant placeholders: the store substitutes the values recorded at
    // approval time when it consumes the code.
    let new_session = NewSession {
        token_sha256: hash_session_token(&raw_token),
        user_id: uuid::Uuid::nil(),
        tenant_id: uuid::Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at,
        created_at: now,
    };
    let outcome = match auth
        .identity_store
        .poll_device_code(&hash_session_token(&form.device_code), &new_session, now)
        .await
    {
        Ok(o) => o,
        Err(err) => {
            tracing::error!(error = %err, "device poll failed");
            return device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };
    match outcome {
        DevicePoll::Unknown => device_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        DevicePoll::Expired => device_error(StatusCode::BAD_REQUEST, "expired_token"),
        DevicePoll::Consumed => (
            StatusCode::GONE,
            Json(serde_json::json!({ "error": "consumed" })),
        )
            .into_response(),
        DevicePoll::Pending => device_error(StatusCode::BAD_REQUEST, "authorization_pending"),
        DevicePoll::SlowDown { interval_secs } => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "slow_down", "interval": interval_secs })),
        )
            .into_response(),
        DevicePoll::Authorized => Json(serde_json::json!({
            "access_token": raw_token,
            "token_type": "Bearer",
            "expires_in": SESSION_MAX_AGE_SECS,
        }))
        .into_response(),
    }
}

/// Percent-encodes everything outside the RFC 3986 unreserved set, for
/// embedding a path+query as a single query parameter value.
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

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
    let Some((context, seed)) = authenticate_request(&headers, &auth).await else {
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
        return Redirect::to(&format!("/ui/login?next={}", percent_encode(&destination)))
            .into_response();
    };
    let tenants = auth
        .identity_store
        .list_user_tenants(context.user_id)
        .await
        .unwrap_or_else(|err| {
            tracing::warn!(error = %err, "tenant list failed for device approval page");
            Vec::new()
        });
    let csrf = csrf_token_for(&seed);
    let user_code = html_escape(query.user_code.as_deref().unwrap_or_default());
    let mut options = String::new();
    {
        use std::fmt::Write as _;
        for t in &tenants {
            match write!(
                options,
                "<option value=\"{}\">{}</option>",
                html_escape(&t.slug),
                html_escape(&format!("{} ({})", t.display_name, t.role.as_str()))
            ) {
                Ok(()) => {}
                Err(_) => break,
            }
        }
    }
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Approve device — Factory</title></head>\
         <body><h1>Approve device sign-in</h1>\
         <form method=\"post\" action=\"/auth/device/approve\">\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
         <label>User code <input name=\"user_code\" value=\"{user_code}\" required></label>\
         <label>Tenant <select name=\"tenant\">{options}</select></label>\
         <button type=\"submit\">Approve</button></form></body></html>"
    );
    Html(html).into_response()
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
    let Some((context, seed)) = authenticate_request(&headers, &auth).await else {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    };
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    let Ok(tenants) = auth.identity_store.list_user_tenants(context.user_id).await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "tenant lookup failed").into_response();
    };
    let Some(tenant) = tenants.iter().find(|t| t.slug == form.tenant) else {
        return (StatusCode::BAD_REQUEST, "unknown tenant").into_response();
    };
    let now = auth.clock.now();
    let user_code = form.user_code.trim().to_ascii_uppercase();
    match auth.identity_store.authorize_device_code(&user_code, context.user_id, tenant.tenant_id, now).await {
        Ok(true) => Html("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Approved</title></head><body><h1>Device approved</h1><p>Return to your terminal.</p></body></html>").into_response(),
        Ok(false) => (StatusCode::BAD_REQUEST, "code unknown, expired, or already used").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "approval failed").into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct TenantSwitchForm {
    slug: String,
}

/// `POST /auth/tenant/switch` — rotates the caller's session onto another of
/// their tenants (Bearer CLI or browser cookie). Returns the new raw token.
pub async fn tenant_switch(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    axum::Json(form): axum::Json<TenantSwitchForm>,
) -> Response {
    let Some(record) = authenticate_any(&headers, &auth).await else {
        return device_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(tenants) = auth.identity_store.list_user_tenants(record.user_id).await else {
        return device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let Some(tenant) = tenants
        .iter()
        .find(|t| t.slug == form.slug || t.tenant_id.to_string() == form.slug)
    else {
        return device_error(StatusCode::NOT_FOUND, "tenant not found");
    };
    let now = auth.clock.now();
    let Some(expires_at) = session_expiry(now) else {
        return device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let raw_token = mint_session_id();
    let new_session = NewSession {
        token_sha256: hash_session_token(&raw_token),
        user_id: record.user_id,
        tenant_id: tenant.tenant_id,
        kind: record.kind,
        expires_at,
        created_at: now,
    };
    // Recompute the old token hash from whichever credential was presented.
    let old_hash = if let Some(raw) = extract_bearer_token(&headers) {
        hash_session_token(&raw)
    } else if let Some(session_id) = cookie_session_id(&headers) {
        hash_session_token(&session_id)
    } else {
        return device_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if let Err(err) = auth
        .identity_store
        .rotate_session(&old_hash, &new_session, now)
        .await
    {
        return device_error(StatusCode::BAD_REQUEST, &err.to_string());
    }
    let mut res = Json(serde_json::json!({
        "access_token": raw_token,
        "tenant_slug": tenant.slug,
        "expires_in": SESSION_MAX_AGE_SECS,
    }))
    .into_response();
    if record.kind == SessionKind::Browser {
        append_cookie(
            &mut res,
            &session_cookie_value(
                &raw_token,
                request_is_https(&headers),
                Some(SESSION_MAX_AGE_SECS),
            ),
        );
    }
    res
}

/// `POST /auth/logout` — revokes the Bearer CLI session (`factory logout`).
pub async fn bearer_logout(State(auth): State<AuthState>, headers: HeaderMap) -> Response {
    if let Some(raw) = extract_bearer_token(&headers)
        && let Err(err) = auth
            .identity_store
            .revoke_session(&hash_session_token(&raw), auth.clock.now())
            .await
    {
        tracing::warn!(error = %err, "cli session revoke failed");
    }
    StatusCode::NO_CONTENT.into_response()
}
