use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use factory_api::auth::{LoginAllowlist, extract_bearer_token, hash_session_token};
use factory_core::identity::{
    AuthContext, IdentityProvider, IdentityStore, ResolvedSession, SessionKind,
};
use factory_core::llm_crypto::SecretEncryption;
use factory_core::llm_provider::{LlmEnrollmentRegistry, LlmProviderStore};
use factory_core::ports::Clock;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Name of the `HttpOnly` cookie carrying the UI session.
pub const SESSION_COOKIE: &str = "factory_session";
/// Name of the pre-auth double-submit CSRF cookie (see `login_page`).
pub const CSRF_COOKIE: &str = "factory_csrf";
/// Name of the OAuth state cookie planted by `GET /auth/github`.
pub const STATE_COOKIE: &str = "factory_oauth_state";
/// Form field carrying the CSRF token on every state-changing UI POST.
pub const CSRF_FIELD: &str = "csrf_token";
/// Session lifetime: long enough for a working shift. Expiry is enforced
/// server-side via [`IdentityStore::resolve_session`] using the injected
/// [`Clock`]; a leaked session token stops working at expiry or on revocation.
pub(crate) const SESSION_MAX_AGE_SECS: u32 = 43_200; // 12h
pub(crate) const AUTH_REQUEST_TTL_SECS: i64 = 600;
pub(crate) const DEVICE_CODE_TTL_SECS: i64 = 600;
pub(crate) const DEVICE_CODE_INTERVAL_SECS: i64 = 5;

/// Shared dependencies for Web UI authentication routes and middleware.
#[derive(Clone)]
pub struct AuthState {
    pub identity_store: Arc<dyn IdentityStore>,
    pub identity_provider: Arc<dyn IdentityProvider>,
    pub allowlist: Arc<LoginAllowlist>,
    pub clock: Arc<dyn Clock>,
    pub llm_provider_store: Option<Arc<dyn LlmProviderStore>>,
    pub llm_enrollments: Arc<LlmEnrollmentRegistry>,
    /// Serve-side HPKE sealer (public key only); `None` disables the
    /// `/auth/llm/*` routes with 503.
    pub secret_sealer: Option<SecretEncryption>,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: bool,
    next: String,
}

/// Synchronizer CSRF token for an authenticated session, derived one-way
/// from the resolved session-token hash so a cross-origin attacker (who
/// never learns the raw token) cannot forge it. Inserted into request
/// extensions by `require_ui_auth` and rendered into every form.
#[derive(Debug, Clone)]
pub struct CsrfToken(pub String);

pub(crate) fn render_login(error: bool, next: &str, status: StatusCode) -> Response {
    match (LoginTemplate {
        error,
        next: next.to_owned(),
    })
    .render()
    {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (status, "Sign in to continue.").into_response(),
    }
}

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
    let (a, b) = (expected.as_bytes(), provided.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True when `provided` matches the session-bound [`CsrfToken`] extension
/// populated once by [`require_ui_auth`].
///
/// Performs a pure constant-time comparison without hitting the store
/// a second time.
#[must_use]
pub fn csrf_matches(expected: &CsrfToken, provided: Option<&str>) -> bool {
    provided.is_some_and(|candidate| tokens_match(&expected.0, candidate))
}

pub use crate::origin::{reject_cross_origin_post, same_origin};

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
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let Some(value) = pair
            .trim()
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
        else {
            continue;
        };
        let value = value.trim();
        return (!value.is_empty() && value.len() <= 128 && value.is_ascii())
            .then(|| value.to_owned());
    }
    None
}

pub(crate) fn append_cookie(res: &mut Response, value: &str) {
    if let Ok(cookie) = HeaderValue::try_from(value) {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

fn csrf_cookie_value(token: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{CSRF_COOKIE}={token}; Path=/ui; HttpOnly; SameSite=Strict{secure_attr}")
}

fn csrf_cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let value = pair
            .trim()
            .strip_prefix(CSRF_COOKIE)?
            .strip_prefix('=')?
            .trim();
        (!value.is_empty() && value.len() <= 128 && value.is_ascii()).then(|| value.to_owned())
    })
}

/// Returns the pre-auth CSRF token for this browser, generating a fresh
/// random one when the cookie is absent/invalid. The caller must plant it
/// via `with_csrf_cookie` when `generated` is true.
fn pre_auth_csrf_token(headers: &HeaderMap) -> (String, bool) {
    csrf_cookie_token(headers)
        .map_or_else(|| (uuid::Uuid::new_v4().to_string(), true), |t| (t, false))
}

fn with_csrf_cookie(mut res: Response, token: &str, secure: bool) -> Response {
    if let Ok(cookie) = HeaderValue::try_from(csrf_cookie_value(token, secure)) {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    res
}

pub(crate) fn request_is_https(headers: &HeaderMap) -> bool {
    // Only the first (closest-proxy) value counts; deployments must strip
    // this header at the edge or set it themselves.
    headers
        .get("x-forwarded-proto")
        .and_then(|raw| raw.to_str().ok())
        .and_then(|proto| proto.split(',').next())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

pub(crate) fn cookie_session_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let Some(session_id) = pair
            .trim()
            .strip_prefix(SESSION_COOKIE)
            .and_then(|rest| rest.strip_prefix('='))
        else {
            continue;
        };
        let session_id = session_id.trim();
        return (!session_id.is_empty() && session_id.len() <= 128 && session_id.is_ascii())
            .then(|| session_id.to_owned());
    }
    None
}

/// Resolves the browser session cookie to an [`AuthContext`] plus the CSRF
/// seed (the session token hash hex). Cookie-only: `/ui/*` never accepts
/// Bearer/Basic headers, and `/v1/*` never accepts cookies.
pub(crate) async fn authenticate_request(
    headers: &HeaderMap,
    auth: &AuthState,
) -> Option<(AuthContext, String)> {
    let session_id = cookie_session_id(headers)?;
    let token_sha256 = hash_session_token(&session_id);
    let now = auth.clock.now();
    let record = match auth
        .identity_store
        .resolve_session(&token_sha256, now)
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => return None,
        Err(err) => {
            tracing::warn!(error = %err, "ui session lookup failed; failing closed");
            return None;
        }
    };
    (record.kind == SessionKind::Browser)
        .then(|| (record.context(), token_sha256.as_str().to_owned()))
}

/// Resolves either credential kind for `/auth/*` endpoints that both the
/// browser (cookie) and CLI (Bearer) may call. Returns the resolved session.
pub(crate) async fn authenticate_any(
    headers: &HeaderMap,
    auth: &AuthState,
) -> Option<ResolvedSession> {
    let now = auth.clock.now();
    if let Some(raw) = extract_bearer_token(headers) {
        if let Ok(Some(record)) = auth
            .identity_store
            .resolve_session(&hash_session_token(&raw), now)
            .await
        {
            return (record.kind == SessionKind::Cli).then_some(record);
        }
        return None;
    }
    let session_id = cookie_session_id(headers)?;
    let record = auth
        .identity_store
        .resolve_session(&hash_session_token(&session_id), now)
        .await
        .ok()??;
    (record.kind == SessionKind::Browser).then_some(record)
}

/// Mints a 64-hex-char opaque session ID from two `UUIDv4` values (244 bits of
/// OS CSPRNG entropy, no extra crate dependency).
pub(crate) fn mint_session_id() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// `GET /ui/csrf` — returns the active session's synchronizer CSRF token.
pub async fn csrf_endpoint(
    axum::extract::Extension(csrf): axum::extract::Extension<CsrfToken>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "csrf_token": csrf.0 }))
}

/// `GET /ui/login` — the in-page sign-in screen. Already-authenticated
/// visitors are sent straight to their destination.
pub async fn login_page(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let next = safe_next(query.next.as_deref());
    if authenticate_request(&headers, &auth).await.is_some() {
        return Redirect::to(&next).into_response();
    }
    render_login(query.error, &next, StatusCode::OK)
}

/// `POST /ui/logout` — revokes the server-side session and clears the
/// cookie. Requires the session-bound CSRF token; origin is enforced by
/// middleware. Resolves the session once (this route sits outside `require_ui_auth`).
pub async fn logout(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    let Some((_, seed)) = authenticate_request(&headers, &auth).await else {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    };
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    if let Some(session_id) = cookie_session_id(&headers)
        && let Err(err) = auth
            .identity_store
            .revoke_session(&hash_session_token(&session_id), auth.clock.now())
            .await
    {
        tracing::warn!(error = %err, "failed to revoke ui session in store");
    }
    let mut res = Redirect::to("/ui/login").into_response();
    if let Ok(cookie) =
        HeaderValue::try_from(session_cookie_value("", request_is_https(&headers), None))
    {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    res
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    next: Option<String>,
    #[serde(default, deserialize_with = "deserialize_error_flag")]
    error: bool,
}

fn deserialize_error_flag<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(matches!(raw.as_deref(), Some("1" | "true")))
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    #[serde(default)]
    csrf_token: String,
}

/// Authenticates UI/SSE requests via the opaque `factory_session` cookie
/// planted by [`github_callback`] (resolved once per request via
/// [`IdentityStore::resolve_session`]). Bearer/Basic headers are not accepted.
///
/// Unauthenticated page loads get the in-page login screen (never a
/// `WWW-Authenticate` challenge, so no native browser prompt); other
/// unauthenticated requests get a bare `401`.
pub async fn require_ui_auth(
    State(auth): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    let resolved = authenticate_request(req.headers(), &auth).await;

    let Some((context, seed)) = resolved else {
        // Script assets, the SSE stream, and non-browser clients get a bare
        // 401; only genuine page loads get the in-page login screen (no Accept
        // header means a browser page load, so it still gets the login page).
        let path = req.uri().path();
        let wants_html = req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|accept| accept.contains("text/html"));
        let is_asset_or_stream = std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
            || path.ends_with("/events")
            || path == "/ui/csrf";
        if (req.method() == Method::GET || req.method() == Method::HEAD)
            && wants_html
            && !is_asset_or_stream
        {
            let destination = req
                .uri()
                .path_and_query()
                .map_or_else(|| "/ui".to_owned(), |pq| pq.as_str().to_owned());
            let (csrf_token, generated) = pre_auth_csrf_token(req.headers());
            let res = render_login(false, &destination, StatusCode::UNAUTHORIZED);
            return if generated {
                with_csrf_cookie(res, &csrf_token, request_is_https(req.headers()))
            } else {
                res
            };
        }
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    };

    req.extensions_mut().insert(context);
    req.extensions_mut()
        .insert(CsrfToken(csrf_token_for(&seed)));
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_next_only_allows_ui_paths() {
        assert_eq!(safe_next(Some("/ui/workflows")), "/ui/workflows");
        assert_eq!(safe_next(Some("/ui/runs/abc#plan")), "/ui/runs/abc#plan");
        assert_eq!(
            safe_next(Some("/auth/device?user_code=ABCD2345")),
            "/auth/device?user_code=ABCD2345"
        );
        assert_eq!(safe_next(Some("/auth/device/approve")), "/ui");
        assert_eq!(safe_next(Some("https://evil.example/ui")), "/ui");
        assert_eq!(safe_next(Some("//evil.example/ui")), "/ui");
        assert_eq!(safe_next(Some("/ui\\@evil.example")), "/ui");
        assert_eq!(safe_next(Some("/api/v1/runs")), "/ui");
        assert_eq!(safe_next(Some("")), "/ui");
        assert_eq!(safe_next(None), "/ui");
        // Non-ASCII would make `Redirect::to` panic in axum 0.8.
        assert_eq!(safe_next(Some("/ui/runs/caf\u{e9}")), "/ui");
    }

    #[test]
    fn csrf_token_is_bound_to_the_session_credential() {
        let token = csrf_token_for("super-secret-token-12345678");
        assert_ne!(token, "super-secret-token-12345678");
        assert_ne!(token, csrf_token_for("other-token"));
        let expected = CsrfToken(token.clone());
        assert!(csrf_matches(&expected, Some(&token)));
        assert!(!csrf_matches(&expected, Some("forged")));
        assert!(!csrf_matches(&expected, None));
        let mut headers = HeaderMap::new();
        // Cross-origin Origin is rejected; same-origin and absent pass.
        headers.insert(header::HOST, HeaderValue::from_static("factory.internal"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!same_origin(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://factory.internal"),
        );
        assert!(same_origin(&headers));
        headers.remove(header::ORIGIN);
        assert!(same_origin(&headers));
    }

    #[test]
    fn session_cookie_round_trips_through_cookie_header() {
        let cookie = session_cookie_value("opaque-session-id", true, Some(60));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Path=/;"));
        assert!(cookie.contains("Secure"));
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        assert_eq!(
            cookie_session_id(&headers).as_deref(),
            Some("opaque-session-id")
        );
    }
}
