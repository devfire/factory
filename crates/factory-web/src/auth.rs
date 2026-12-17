use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use factory_api::auth::ApiKeyStore;
use serde::Deserialize;

const MAX_AUTH_HEADER_BYTES: usize = 512;
const MAX_SESSION_COOKIE_BYTES: usize = 1024;

/// Name of the HttpOnly cookie carrying the UI session.
pub const SESSION_COOKIE: &str = "factory_session";
/// Session lifetime: long enough for a working shift, short enough that a
/// leaked cookie is not a permanent credential.
const SESSION_MAX_AGE_SECS: u32 = 43_200; // 12h

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: bool,
    next: String,
}

fn render_login(error: bool, next: &str, status: StatusCode) -> Response {
    match (LoginTemplate { error, next: next.to_owned() }).render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (status, "Sign in to continue.").into_response(),
    }
}

/// Only same-origin UI paths may be post-login destinations; anything else
/// (absolute URLs, `//host`, backslash tricks) falls back to `/ui`.
fn safe_next(next: Option<&str>) -> String {
    let Some(next) = next.map(str::trim).filter(|n| !n.is_empty()) else {
        return "/ui".to_owned();
    };
    let is_ui_path = next == "/ui" || next.starts_with("/ui/") || next.starts_with("/ui?") || next.starts_with("/ui#");
    if is_ui_path && !next.contains('\\') && !next.chars().any(char::is_control) {
        next.to_owned()
    } else {
        "/ui".to_owned()
    }
}

fn session_cookie_value(token: &str, secure: bool, max_age_secs: Option<u32>) -> String {
    let encoded = STANDARD.encode(token.as_bytes());
    let max_age = max_age_secs.unwrap_or(0);
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={encoded}; Path=/ui; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure_attr}")
}

fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|raw| raw.to_str().ok())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    if raw.len() > MAX_SESSION_COOKIE_BYTES + SESSION_COOKIE.len() + 64 {
        return None;
    }
    for pair in raw.split(';') {
        let Some(encoded) = pair.trim().strip_prefix(SESSION_COOKIE).and_then(|rest| rest.strip_prefix('=')) else {
            continue;
        };
        if encoded.len() > MAX_SESSION_COOKIE_BYTES {
            return None;
        }
        let decoded = STANDARD.decode(encoded.trim()).ok()?;
        return String::from_utf8(decoded).ok().filter(|token| !token.trim().is_empty());
    }
    None
}

fn request_token(headers: &HeaderMap) -> Option<String> {
    let header_token = headers
        .get(header::AUTHORIZATION)
        .filter(|raw| raw.len() <= MAX_AUTH_HEADER_BYTES)
        .and_then(|raw| raw.to_str().ok())
        .and_then(extract_token);
    header_token.or_else(|| cookie_token(headers))
}

/// `GET /ui/login` — the in-page sign-in screen. Already-authenticated
/// visitors are sent straight to their destination.
pub async fn login_page(State(keys): State<Arc<ApiKeyStore>>, headers: HeaderMap, Query(query): Query<LoginQuery>) -> Response {
    let next = safe_next(query.next.as_deref());
    if request_token(&headers).is_some_and(|token| keys.authenticate(&token).is_some()) {
        return Redirect::to(&next).into_response();
    }
    render_login(query.error, &next, StatusCode::OK)
}

/// `POST /ui/login` — verifies the API key and plants the session cookie.
/// A bad key re-renders the page with an error; no `WWW-Authenticate`
/// header is ever sent, so the browser's native prompt never appears.
pub async fn login_submit(State(keys): State<Arc<ApiKeyStore>>, headers: HeaderMap, Form(form): Form<LoginForm>) -> Response {
    let next = safe_next(form.next.as_deref());
    let token = form.api_key.trim();
    if token.is_empty() || keys.authenticate(token).is_none() {
        return render_login(true, &next, StatusCode::UNAUTHORIZED);
    }
    let mut res = Redirect::to(&next).into_response();
    if let Ok(cookie) = HeaderValue::try_from(session_cookie_value(token, request_is_https(&headers), Some(SESSION_MAX_AGE_SECS))) {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    res
}

/// `POST /ui/logout` — clears the session cookie.
pub async fn logout() -> Response {
    let mut res = Redirect::to("/ui/login").into_response();
    if let Ok(cookie) = HeaderValue::try_from(session_cookie_value("", false, None)) {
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
    Ok(matches!(raw.as_deref(), Some("1") | Some("true")))
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    api_key: String,
    next: Option<String>,
}

/// Authenticates UI/SSE requests via `Bearer <token>`, `Basic <base64(user:token)>`,
/// or the `factory_session` cookie planted by [`login_submit`], all checked with
/// constant-time `ApiKeyStore::authenticate`. Principal always comes from the key store.
///
/// Unauthenticated page loads get the in-page login screen (never a
/// `WWW-Authenticate` challenge, so no native browser prompt); other
/// unauthenticated requests get a bare `401`.
pub async fn require_ui_auth(State(keys): State<Arc<ApiKeyStore>>, mut req: Request, next: Next) -> Response {
    let token = request_token(req.headers());

    let Some(principal) = token.as_deref().and_then(|t| keys.authenticate(t)) else {
        if req.method() == Method::GET || req.method() == Method::HEAD {
            let destination = req.uri().path_and_query().map_or_else(|| "/ui".to_owned(), |pq| pq.as_str().to_owned());
            return render_login(false, &destination, StatusCode::UNAUTHORIZED);
        }
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    };

    req.extensions_mut().insert(principal);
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
    }

    #[test]
    fn session_cookie_round_trips_through_cookie_header() {
        let cookie = session_cookie_value("super-secret-token", true, Some(60));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        assert_eq!(cookie_token(&headers).as_deref(), Some("super-secret-token"));
    }
}
