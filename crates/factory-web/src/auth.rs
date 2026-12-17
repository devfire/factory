use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use factory_api::auth::{ApiKeyStore, Principal};
use serde::Deserialize;

const MAX_AUTH_HEADER_BYTES: usize = 512;

/// Name of the `HttpOnly` cookie carrying the UI session.
pub const SESSION_COOKIE: &str = "factory_session";
/// Name of the pre-auth double-submit CSRF cookie (see `login_page`).
pub const CSRF_COOKIE: &str = "factory_csrf";
/// Form field carrying the CSRF token on every state-changing UI POST.
pub const CSRF_FIELD: &str = "csrf_token";
/// Session lifetime: long enough for a working shift. Expiry is enforced
/// server-side (see `ApiKeyStore::create_session`); a leaked session ID
/// stops working at expiry or on logout revocation.
const SESSION_MAX_AGE_SECS: u32 = 43_200; // 12h

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: bool,
    next: String,
    csrf_token: String,
}

/// Synchronizer CSRF token for an authenticated session, derived one-way
/// from the API key so a cross-origin attacker (who never learns the key)
/// cannot forge it. Inserted into request extensions by `require_ui_auth`
/// and rendered into every state-changing form.
#[derive(Debug, Clone)]
pub struct CsrfToken(pub String);

fn render_login(error: bool, next: &str, csrf_token: &str, status: StatusCode) -> Response {
    match (LoginTemplate { error, next: next.to_owned(), csrf_token: csrf_token.to_owned() }).render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (status, "Sign in to continue.").into_response(),
    }
}

/// One-way derivation: `SHA-256("factory-csrf-v1\0" || token)`, hex-encoded.
/// Leaking a rendered token therefore does not leak the API key.
#[must_use]
pub fn csrf_token_for(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"factory-csrf-v1\0");
    hasher.update(token.as_bytes());
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time equality so token checks do not leak prefix matches.
fn tokens_match(expected: &str, provided: &str) -> bool {
    let (a, b) = (expected.as_bytes(), provided.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True when the session credential on this request may authorize a
/// state-changing POST carrying `provided` in the `csrf_token` form field.
///
/// The expected token is derived one-way from the resolved credential: the
/// Bearer key for header auth, or the opaque session ID for cookie auth.
#[must_use]
pub fn csrf_valid(headers: &HeaderMap, keys: &ApiKeyStore, provided: Option<&str>) -> bool {
    let Some(provided) = provided else { return false };
    authenticate_request(headers, keys).is_some_and(|(_, seed)| tokens_match(&csrf_token_for(&seed), provided))
}

/// Rejects cross-origin state-changing requests. If `Origin` (preferred) or
/// `Referer` is present, its authority must equal the request `Host` — this
/// blocks cross-site and same-site-sibling-subdomain form posts. Requests
/// with neither header (non-browser clients) fall through to the token check.
#[must_use]
pub fn same_origin(headers: &HeaderMap) -> bool {
    let source = headers.get(header::ORIGIN).or_else(|| headers.get(header::REFERER));
    let Some(source) = source.and_then(|v| v.to_str().ok()) else { return true };
    let Some(authority) = source.split("://").nth(1).and_then(|rest| rest.split('/').next()) else { return false };
    headers.get(header::HOST).and_then(|v| v.to_str().ok()).is_some_and(|host| host.eq_ignore_ascii_case(authority))
}

/// Middleware applying `same_origin` to every non-GET/HEAD request.
pub async fn reject_cross_origin_post(req: Request, next: Next) -> Response {
    if !matches!(req.method(), &Method::GET | &Method::HEAD) && !same_origin(req.headers()) {
        return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
    }
    next.run(req).await
}

/// Only same-origin UI paths may be post-login destinations; anything else
/// (absolute URLs, `//host`, backslash tricks) falls back to `/ui`.
fn safe_next(next: Option<&str>) -> String {
    let Some(next) = next.map(str::trim).filter(|n| !n.is_empty()) else {
        return "/ui".to_owned();
    };
    let is_ui_path = next == "/ui" || next.starts_with("/ui/") || next.starts_with("/ui?") || next.starts_with("/ui#");
    // `is_ascii` matters: `Redirect::to` panics on non-ASCII bytes in axum 0.8.
    if next.is_ascii() && is_ui_path && !next.contains('\\') && !next.chars().any(char::is_control) {
        next.to_owned()
    } else {
        "/ui".to_owned()
    }
}

fn session_cookie_value(session_id: &str, secure: bool, max_age_secs: Option<u32>) -> String {
    let max_age = max_age_secs.unwrap_or(0);
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={session_id}; Path=/ui; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure_attr}")
}

fn csrf_cookie_value(token: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{CSRF_COOKIE}={token}; Path=/ui; HttpOnly; SameSite=Strict{secure_attr}")
}

fn csrf_cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let value = pair.trim().strip_prefix(CSRF_COOKIE)?.strip_prefix('=')?.trim();
        (!value.is_empty() && value.len() <= 128 && value.is_ascii()).then(|| value.to_owned())
    })
}

/// Returns the pre-auth CSRF token for this browser, generating a fresh
/// random one when the cookie is absent/invalid. The caller must plant it
/// via `with_csrf_cookie` when `generated` is true.
fn pre_auth_csrf_token(headers: &HeaderMap) -> (String, bool) {
    csrf_cookie_token(headers).map_or_else(|| (uuid::Uuid::new_v4().to_string(), true), |t| (t, false))
}

fn with_csrf_cookie(mut res: Response, token: &str, secure: bool) -> Response {
    if let Ok(cookie) = HeaderValue::try_from(csrf_cookie_value(token, secure)) {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    res
}

fn request_is_https(headers: &HeaderMap) -> bool {
    // Only the first (closest-proxy) value counts; deployments must strip
    // this header at the edge or set it themselves.
    headers
        .get("x-forwarded-proto")
        .and_then(|raw| raw.to_str().ok())
        .and_then(|proto| proto.split(',').next())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

fn cookie_session_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let Some(session_id) = pair.trim().strip_prefix(SESSION_COOKIE).and_then(|rest| rest.strip_prefix('=')) else {
            continue;
        };
        let session_id = session_id.trim();
        return (!session_id.is_empty() && session_id.len() <= 128 && session_id.is_ascii()).then(|| session_id.to_owned());
    }
    None
}

fn header_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .filter(|raw| raw.len() <= MAX_AUTH_HEADER_BYTES)
        .and_then(|raw| raw.to_str().ok())
        .and_then(extract_token)
}

/// Resolves the request credential: Bearer/Basic header first, else the
/// opaque `factory_session` cookie. Returns the principal plus the seed the
/// CSRF token is derived from (the key itself for header auth, the session
/// ID for cookie auth).
fn authenticate_request(headers: &HeaderMap, keys: &ApiKeyStore) -> Option<(Principal, String)> {
    if let Some(token) = header_token(headers) {
        return keys.authenticate(&token).map(|principal| (principal, token));
    }
    let session_id = cookie_session_id(headers)?;
    keys.resolve_session(&session_id).map(|principal| (principal, session_id))
}

/// `GET /ui/login` — the in-page sign-in screen. Already-authenticated
/// visitors are sent straight to their destination.
pub async fn login_page(State(keys): State<Arc<ApiKeyStore>>, headers: HeaderMap, Query(query): Query<LoginQuery>) -> Response {
    let next = safe_next(query.next.as_deref());
    if authenticate_request(&headers, &keys).is_some() {
        return Redirect::to(&next).into_response();
    }
    let (csrf_token, generated) = pre_auth_csrf_token(&headers);
    let res = render_login(query.error, &next, &csrf_token, StatusCode::OK);
    if generated { with_csrf_cookie(res, &csrf_token, request_is_https(&headers)) } else { res }
}

/// `POST /ui/login` — verifies the API key and plants the session cookie.
/// A bad key re-renders the page with an error; no `WWW-Authenticate`
/// header is ever sent, so the browser's native prompt never appears.
pub async fn login_submit(State(keys): State<Arc<ApiKeyStore>>, headers: HeaderMap, Form(form): Form<LoginForm>) -> Response {
    let next = safe_next(form.next.as_deref());
    // Login CSRF: the submitted token must match the pre-auth double-submit
    // cookie planted by `login_page`. Origin is enforced by middleware.
    let cookie_token = csrf_cookie_token(&headers);
    if !cookie_token.as_deref().is_some_and(|expected| tokens_match(expected, &form.csrf_token)) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    let csrf_token = cookie_token.unwrap_or_default();
    let token = form.api_key.trim();
    if token.is_empty() || keys.authenticate(token).is_none() {
        return render_login(true, &next, &csrf_token, StatusCode::UNAUTHORIZED);
    }
    let mut res = Redirect::to(&next).into_response();
    if let Some(session_id) = keys.create_session(token, Duration::from_secs(u64::from(SESSION_MAX_AGE_SECS)))
        && let Ok(cookie) = HeaderValue::try_from(session_cookie_value(&session_id, request_is_https(&headers), Some(SESSION_MAX_AGE_SECS)))
    {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    res
}

/// `POST /ui/logout` — revokes the server-side session and clears the
/// cookie. Requires the session-bound CSRF token; origin is enforced by
/// middleware.
pub async fn logout(State(keys): State<Arc<ApiKeyStore>>, headers: HeaderMap, Form(form): Form<LogoutForm>) -> Response {
    if !csrf_valid(&headers, &keys, Some(&form.csrf_token)) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    if let Some(session_id) = cookie_session_id(&headers) {
        keys.revoke_session(&session_id);
    }
    let mut res = Redirect::to("/ui/login").into_response();
    if let Ok(cookie) = HeaderValue::try_from(session_cookie_value("", request_is_https(&headers), None)) {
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
pub struct LoginForm {
    api_key: String,
    next: Option<String>,
    #[serde(default)]
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    #[serde(default)]
    csrf_token: String,
}

/// Authenticates UI/SSE requests via `Bearer <token>`, `Basic <base64(user:token)>`,
/// or the opaque `factory_session` cookie planted by [`login_submit`]
/// (resolved server-side via `ApiKeyStore::resolve_session`). Principal
/// always comes from the key store.
///
/// Unauthenticated page loads get the in-page login screen (never a
/// `WWW-Authenticate` challenge, so no native browser prompt); other
/// unauthenticated requests get a bare `401`.
pub async fn require_ui_auth(State(keys): State<Arc<ApiKeyStore>>, mut req: Request, next: Next) -> Response {
    let resolved = authenticate_request(req.headers(), &keys);

    let Some((principal, seed)) = resolved else {
        // Script assets, the SSE stream, and non-browser clients get a bare
        // 401; only genuine page loads get the in-page login screen (no Accept
        // header means a browser page load, so it still gets the login page).
        let path = req.uri().path();
        let wants_html = req.headers().get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_none_or(|accept| accept.contains("text/html"));
        let is_asset_or_stream = path.ends_with(".js") || path.ends_with("/events");
        if (req.method() == Method::GET || req.method() == Method::HEAD) && wants_html && !is_asset_or_stream {
            let destination = req.uri().path_and_query().map_or_else(|| "/ui".to_owned(), |pq| pq.as_str().to_owned());
            let (csrf_token, generated) = pre_auth_csrf_token(req.headers());
            let res = render_login(false, &destination, &csrf_token, StatusCode::UNAUTHORIZED);
            return if generated { with_csrf_cookie(res, &csrf_token, request_is_https(req.headers())) } else { res };
        }
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    };

    req.extensions_mut().insert(principal);
    req.extensions_mut().insert(CsrfToken(csrf_token_for(&seed)));
    next.run(req).await
}

fn extract_token(auth: &str) -> Option<String> {
    if let Some(bearer) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
        let t = bearer.trim();
        return (!t.is_empty()).then(|| t.to_owned());
    }
    let encoded = auth.strip_prefix("Basic ").or_else(|| auth.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (_user, password) = pair.split_once(':')?;
    let t = password.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_next_only_allows_ui_paths() {
        assert_eq!(safe_next(Some("/ui/workflows")), "/ui/workflows");
        assert_eq!(safe_next(Some("/ui/runs/abc#plan")), "/ui/runs/abc#plan");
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
        use secrecy::SecretString;
        let keys = ApiKeyStore::from_spec(&SecretString::from("alice:super-secret-token-12345678")).unwrap();
        let token = csrf_token_for("super-secret-token-12345678");
        assert_ne!(token, "super-secret-token-12345678");
        assert_ne!(token, csrf_token_for("other-token"));
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str("Bearer super-secret-token-12345678").unwrap());
        assert!(csrf_valid(&headers, &keys, Some(&token)));
        assert!(!csrf_valid(&headers, &keys, Some("forged")));
        assert!(!csrf_valid(&headers, &keys, None));
        // Cross-origin Origin is rejected; same-origin and absent pass.
        headers.insert(header::HOST, HeaderValue::from_static("factory.internal"));
        headers.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!same_origin(&headers));
        headers.insert(header::ORIGIN, HeaderValue::from_static("https://factory.internal"));
        assert!(same_origin(&headers));
        headers.remove(header::ORIGIN);
        assert!(same_origin(&headers));
    }

    #[test]
    fn session_cookie_round_trips_through_cookie_header() {
        let cookie = session_cookie_value("opaque-session-id", true, Some(60));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        assert!(!cookie.contains("super-secret-token-12345678"), "cookie must not carry the API key");
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        assert_eq!(cookie_session_id(&headers).as_deref(), Some("opaque-session-id"));
    }
}
