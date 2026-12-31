//! Browser cookie helpers, synchronizer CSRF token derivation/verification,
//! post-login redirect sanitization, and OAuth state cookie verification.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use factory_api::auth_service::IssuedSession;
use factory_api::error::ApiError;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{AUTH_REQUEST_TTL_SECS, CsrfToken, LOGIN_CSRF_COOKIE, SESSION_COOKIE, STATE_COOKIE};

/// One-way derivation: `SHA-256("factory-csrf-v1\0" || token)`, hex-encoded.
/// Leaking a rendered token therefore does not leak the session token.
#[must_use]
pub fn csrf_token_for(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"factory-csrf-v1\0");
    hasher.update(token.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Constant-time equality so token checks do not leak prefix matches.
pub(crate) fn tokens_match(expected: &str, provided: &str) -> bool {
    expected.as_bytes().ct_eq(provided.as_bytes()).into()
}

/// True when `provided` matches the session-bound [`CsrfToken`] extension
/// populated once by [`super::require_ui_auth`].
///
/// Performs a pure constant-time comparison without hitting the store
/// a second time.
#[must_use]
pub fn csrf_matches(expected: &CsrfToken, provided: Option<&str>) -> bool {
    provided.is_some_and(|candidate| tokens_match(&expected.0, candidate))
}

/// Rejects requests whose candidate CSRF token does not match the session's
/// [`CsrfToken`] extension.
///
/// # Errors
///
/// Returns a `403 Forbidden` [`ApiError`] on mismatch or missing token.
pub(crate) fn require_csrf(csrf: &CsrfToken, token: Option<&str>) -> Result<(), ApiError> {
    if csrf_matches(csrf, token) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "urn:factory:error:csrf",
            "Forbidden",
            "CSRF validation failed",
        ))
    }
}

/// Only same-origin UI paths may be post-login destinations; anything else
/// (absolute URLs, `//host`, backslash tricks) falls back to `/ui`.
pub(crate) fn safe_next(next: Option<&str>) -> String {
    let Some(next) = next.map(str::trim).filter(|n| !n.is_empty()) else {
        return "/ui".to_owned();
    };
    // The device-approval page is the one non-`/ui` post-login destination:
    // `factory login` sends unauthenticated browsers there, and sign-in must
    // return them to it (with `?user_code=…`) so they can approve the CLI.
    let is_ui_path = next == "/ui"
        || next.starts_with("/ui/")
        || next.starts_with("/ui?")
        || next.starts_with("/ui#")
        || next == "/auth/device"
        || next.starts_with("/auth/device?")
        || next.starts_with("/auth/device#");
    // `is_ascii` matters: `Redirect::to` panics on non-ASCII bytes in axum 0.8.
    if next.is_ascii() && is_ui_path && !next.contains('\\') && !next.chars().any(char::is_control)
    {
        next.to_owned()
    } else {
        "/ui".to_owned()
    }
}

pub(crate) fn session_cookie_value(
    session_id: &str,
    secure: bool,
    max_age_secs: Option<u32>,
) -> String {
    // `SameSite=Lax; Path=/` (spec): deep links into /ui stay logged in and
    // /auth can share the cookie; UI POSTs are protected by CSRF tokens.
    let max_age = max_age_secs.unwrap_or(0);
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={session_id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_attr}"
    )
}

/// Pre-session CSRF cookie. `Lax` rather than `Strict`: a cross-site link to
/// the sign-in page must still send it, or each such visit would replace it and
/// invalidate forms already open. Neither is sent on a cross-site POST.
pub(super) fn login_csrf_cookie_value(seed: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{LOGIN_CSRF_COOKIE}={seed}; Path=/; HttpOnly; SameSite=Lax{secure_attr}")
}

/// OAuth state cookie: `SameSite=Lax` is load-bearing — GitHub's callback
/// redirect is a cross-site top-level navigation, and `Strict` would
/// withhold the cookie and break every login.
pub(crate) fn state_cookie_value(state: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{STATE_COOKIE}={state}; Path=/auth; HttpOnly; SameSite=Lax; Max-Age={AUTH_REQUEST_TTL_SECS}{secure_attr}"
    )
}

pub(crate) fn clear_state_cookie_value(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{STATE_COOKIE}=; Path=/auth; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}")
}

pub(crate) fn cookie_named(headers: &HeaderMap, name: &str) -> Option<String> {
    // `get_all`: cookies may be split across multiple Cookie headers (HTTP/2).
    for raw in headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for pair in raw.split(';') {
            let Some(value) = pair
                .trim()
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
            else {
                continue;
            };
            let value = value.trim();
            if !value.is_empty() && value.len() <= 128 && value.is_ascii() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

pub(crate) fn append_cookie(res: &mut Response, value: &str) {
    if let Ok(cookie) = HeaderValue::try_from(value) {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

/// Plants the cookie of a freshly issued browser session.
pub(crate) fn append_session_cookie(res: &mut Response, session: &IssuedSession, secure: bool) {
    let cookie = session_cookie_value(
        session.token.expose_secret(),
        secure,
        Some(session.expires_in),
    );
    append_cookie(res, &cookie);
}

/// Lands a completed sign-in on `next` with its session cookie.
pub(crate) fn start_session(session: &IssuedSession, secure: bool, next: &str) -> Response {
    let mut res = Redirect::to(next).into_response();
    append_session_cookie(&mut res, session, secure);
    res
}

pub(crate) fn verify_state_cookie(
    headers: &HeaderMap,
    code: Option<String>,
    state: Option<String>,
) -> Result<(String, String), &'static str> {
    let (Some(code), Some(query_state)) = (code, state) else {
        return Err(
            "Missing code or state: the provider callback URL did not carry both the \
             `code` and `state` query parameters, so there is nothing to verify or \
             exchange. Restart the connection from Factory and let the provider \
             redirect back without editing the callback URL.",
        );
    };
    let Some(cookie_state) = cookie_named(headers, STATE_COOKIE) else {
        return Err(
            "Missing state cookie: the browser did not send the `factory_oauth_state` \
             cookie that Factory set when this login started, so the callback cannot \
             be tied to the login attempt and was rejected before any credential was \
             exchanged. This usually means the callback arrived on a different host \
             than the page you started from (for example starting on `localhost` but \
             returning to `127.0.0.1` — cookies are not shared between those hosts), \
             the cookie expired (logins must finish within 10 minutes), it was \
             cleared, or the browser blocked it. Restart the connection from the \
             same address you will return to, in the same browser and window, and \
             complete the provider sign-in promptly.",
        );
    };
    if !tokens_match(&cookie_state, &query_state) {
        return Err(
            "State mismatch: the `state` in the provider callback URL does not match \
             the `factory_oauth_state` cookie set when this login started, so the \
             callback was rejected as a possible forgery or mix-up between two \
             login attempts (starting a new attempt replaces the cookie). Restart \
             the connection and authorize only the most recent provider page.",
        );
    }
    Ok((code, query_state))
}

pub(crate) fn cookie_session_id(headers: &HeaderMap) -> Option<String> {
    cookie_named(headers, SESSION_COOKIE)
}
