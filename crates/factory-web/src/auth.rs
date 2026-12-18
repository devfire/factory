use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use factory_api::auth::{ApiKeyStore, Principal};
use factory_core::ids::Sha256Hex;
use factory_core::ports::{Clock, NewUiSession, SessionStore};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const MAX_AUTH_HEADER_BYTES: usize = 512;

/// Name of the `HttpOnly` cookie carrying the UI session.
pub const SESSION_COOKIE: &str = "factory_session";
/// Name of the pre-auth double-submit CSRF cookie (see `login_page`).
pub const CSRF_COOKIE: &str = "factory_csrf";
/// Form field carrying the CSRF token on every state-changing UI POST.
pub const CSRF_FIELD: &str = "csrf_token";
/// Session lifetime: long enough for a working shift. Expiry is enforced
/// server-side via [`SessionStore`] using the injected [`Clock`]; a leaked
/// session ID stops working at expiry, on logout revocation, or as soon as
/// the API key that minted it is removed/rotated out of `FACTORY_API_KEYS`.
const SESSION_MAX_AGE_SECS: u32 = 43_200; // 12h

/// Shared dependencies for Web UI authentication routes and middleware.
#[derive(Clone)]
pub struct AuthState {
    pub api_keys: Arc<ApiKeyStore>,
    pub session_store: Arc<dyn SessionStore>,
    pub clock: Arc<dyn Clock>,
}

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
    format!("{:x}", hasher.finalize())
}

/// Constant-time equality so token checks do not leak prefix matches.
fn tokens_match(expected: &str, provided: &str) -> bool {
    let (a, b) = (expected.as_bytes(), provided.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True when `provided` matches the session-bound [`CsrfToken`] extension
/// populated once by [`require_ui_auth`].
///
/// Performs a pure constant-time comparison without hitting [`SessionStore`]
/// a second time.
#[must_use]
pub fn csrf_matches(expected: &CsrfToken, provided: Option<&str>) -> bool {
    provided.is_some_and(|candidate| tokens_match(&expected.0, candidate))
}

/// Rejects cross-origin state-changing requests. If `Origin` (preferred) or
/// `Referer` is present, its authority must equal the request's effective
/// authority — this blocks cross-site and same-site-sibling-subdomain form
/// posts. Requests with neither header (non-browser clients) fall through
/// to the token check.
///
/// The effective authority is the public one the edge proxy reports
/// (`X-Forwarded-Host`, else the `host=` parameter of RFC 7239 `Forwarded`,
/// else `Host`): behind a TLS-terminating proxy the browser's `Origin` names
/// the public authority while `Host` may name the internal upstream, which
/// rejected legitimate logins. A public port carried only in
/// `X-Forwarded-Port` is re-attached. This trusts the forwarding headers
/// exactly as [`request_is_https`] trusts `X-Forwarded-Proto` — the edge
/// must strip or set them; a cross-site form post cannot forge them
/// (non-CORS-safelisted headers require a preflight the attacker's page
/// never passes).
///
/// Authorities compare after normalization: case-folded, userinfo and a
/// single trailing dot stripped, and the scheme's default port (`80`/`443`)
/// dropped — browsers omit default ports in `Origin` while proxies often
/// add them to `Host`, and vice versa.
///
/// The serialized opaque origin `Origin: null` (sandboxed/preview frames,
/// privacy modes) carries no authority to compare, so — like an absent
/// header — it falls through to the CSRF token checks. That stays safe:
/// every state-changing handler verifies a synchronizer token (pre-auth
/// double-submit cookie for login, session-bound token afterwards) and both
/// cookies are `SameSite=Strict`, so a cross-site sandboxed frame can
/// neither read a token nor ride the session cookie.
#[must_use]
pub fn same_origin(headers: &HeaderMap) -> bool {
    let source = headers.get(header::ORIGIN).or_else(|| headers.get(header::REFERER));
    let Some(source) = source.and_then(|v| v.to_str().ok()) else { return true };
    if source.trim().eq_ignore_ascii_case("null") {
        return true;
    }
    let Some((scheme, rest)) = source.split_once("://") else { return false };
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return false;
    }
    let Some(effective) = effective_authority(headers) else { return false };
    normalize_authority(authority, &scheme) == normalize_authority(&effective, &scheme)
}

/// First comma-separated value of a forwarding header, trimmed.
fn first_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok()).and_then(|raw| raw.split(',').next()).map(str::trim).filter(|v| !v.is_empty())
}

/// The `host=` parameter of the first RFC 7239 `Forwarded` element, if any.
fn forwarded_host_param(headers: &HeaderMap) -> Option<&str> {
    let first = headers.get("forwarded").and_then(|v| v.to_str().ok()).and_then(|raw| raw.split(',').next())?;
    first.split(';').find_map(|pair| {
        let (name, value) = pair.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("host") {
            return None;
        }
        let host = value.trim().trim_matches('"');
        (!host.is_empty()).then_some(host)
    })
}

/// Splits `authority` into host (userinfo stripped, IPv6 brackets kept) and
/// numeric port, when present.
fn split_authority(authority: &str) -> (String, Option<&str>) {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(v6) = authority.strip_prefix('[') {
        return match v6.split_once(']') {
            Some((host, tail)) => (format!("[{host}]"), tail.strip_prefix(':').filter(|p| is_numeric_port(p))),
            None => (authority.to_owned(), None),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if is_numeric_port(port) => (host.to_owned(), Some(port)),
        _ => (authority.to_owned(), None),
    }
}

fn is_numeric_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

/// Public authority the browser addressed: the edge proxy's forwarded host
/// (with `X-Forwarded-Port` re-attached when the host carries no port), else
/// the RFC 7239 `Forwarded` host, else the request `Host`.
fn effective_authority(headers: &HeaderMap) -> Option<String> {
    if let Some(forwarded_host) = first_header_value(headers, "x-forwarded-host") {
        let (_, port) = split_authority(forwarded_host);
        return Some(match port {
            Some(_) => forwarded_host.to_owned(),
            None => match first_header_value(headers, "x-forwarded-port") {
                Some(port) if is_numeric_port(port) => format!("{forwarded_host}:{port}"),
                _ => forwarded_host.to_owned(),
            },
        });
    }
    if let Some(host) = forwarded_host_param(headers) {
        return Some(host.to_owned());
    }
    headers.get(header::HOST).and_then(|v| v.to_str().ok()).filter(|host| !host.is_empty()).map(str::to_owned)
}

/// Lowercases `authority`, strips userinfo/trailing dot, and drops `port`
/// when it is `scheme`'s default, so `Example.COM:443` and `example.com`
/// compare equal under `https`.
fn normalize_authority(authority: &str, scheme: &str) -> String {
    let (host, port) = split_authority(authority);
    let host = host.trim_end_matches('.').to_lowercase();
    let is_default_port = matches!((scheme, port), ("http", Some("80")) | ("https", Some("443")));
    match port {
        Some(port) if !is_default_port => format!("{host}:{port}"),
        _ => host,
    }
}

/// Middleware applying `same_origin` to every non-GET/HEAD request.
pub async fn reject_cross_origin_post(mut req: Request, next: Next) -> Response {
    if !matches!(req.method(), &Method::GET | &Method::HEAD) {
        // Proxies speaking origin-form may omit `Host` and carry the
        // authority only in the request URI; restore it for the check.
        if req.headers().get(header::HOST).is_none()
            && let Some(authority) = req.uri().authority().map(|a| a.as_str().to_owned())
            && let Ok(host) = HeaderValue::from_str(&authority)
        {
            req.headers_mut().insert(header::HOST, host);
        }
        if !same_origin(req.headers()) {
            let headers = req.headers();
            tracing::warn!(
                method = %req.method(),
                path = %req.uri().path(),
                origin = ?headers.get(header::ORIGIN),
                referer = ?headers.get(header::REFERER),
                host = ?headers.get(header::HOST),
                forwarded_host = ?headers.get("x-forwarded-host"),
                forwarded_port = ?headers.get("x-forwarded-port"),
                forwarded = ?headers.get("forwarded"),
                "rejecting cross-origin state-changing request"
            );
            return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
        }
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
/// opaque `factory_session` cookie (looked up by `SHA-256(session_id)` in
/// [`SessionStore`] and verified against the currently loaded API keys so
/// sessions cannot outlive key rotation). Returns the principal plus the seed
/// the CSRF token is derived from (the key itself for header auth, the raw
/// session ID for cookie auth).
async fn authenticate_request(headers: &HeaderMap, auth: &AuthState) -> Option<(Principal, String)> {
    if let Some(token) = header_token(headers) {
        return auth.api_keys.authenticate(&token).map(|principal| (principal, token));
    }
    let session_id = cookie_session_id(headers)?;
    let token_sha256 = Sha256Hex::digest_bytes(session_id.as_bytes());
    let now = auth.clock.now();
    let record = match auth.session_store.resolve_session(&token_sha256, now).await {
        Ok(Some(record)) => record,
        Ok(None) => return None,
        Err(err) => {
            tracing::warn!(error = %err, "ui session lookup failed; failing closed");
            return None;
        }
    };
    if record.expires_at <= now {
        return None;
    }
    let principal = Principal::parse(&record.principal).ok()?;
    if !auth.api_keys.is_key_active(&principal, &record.api_key_sha256) {
        return None;
    }
    Some((principal, session_id))
}

/// Mints a 64-hex-char opaque session ID from two `UUIDv4` values (244 bits of
/// OS CSPRNG entropy, no extra crate dependency).
fn mint_session_id() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

/// `GET /ui/csrf` — returns the active session's synchronizer CSRF token.
pub async fn csrf_endpoint(axum::extract::Extension(csrf): axum::extract::Extension<CsrfToken>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "csrf_token": csrf.0 }))
}

/// `GET /ui/login` — the in-page sign-in screen. Already-authenticated
/// visitors are sent straight to their destination.
pub async fn login_page(State(auth): State<AuthState>, headers: HeaderMap, Query(query): Query<LoginQuery>) -> Response {
    let next = safe_next(query.next.as_deref());
    if authenticate_request(&headers, &auth).await.is_some() {
        return Redirect::to(&next).into_response();
    }
    let (csrf_token, generated) = pre_auth_csrf_token(&headers);
    let res = render_login(query.error, &next, &csrf_token, StatusCode::OK);
    if generated { with_csrf_cookie(res, &csrf_token, request_is_https(&headers)) } else { res }
}

/// `POST /ui/login` — verifies the API key, persists a hashed session via
/// [`SessionStore`], and plants the session cookie. A bad key re-renders the
/// page with an error; no `WWW-Authenticate` header is ever sent, so the
/// browser's native prompt never appears.
pub async fn login_submit(State(auth): State<AuthState>, headers: HeaderMap, Form(form): Form<LoginForm>) -> Response {
    let next = safe_next(form.next.as_deref());
    // Login CSRF: the submitted token must match the pre-auth double-submit
    // cookie planted by `login_page`. Origin is enforced by middleware.
    let cookie_token = csrf_cookie_token(&headers);
    if !cookie_token.as_deref().is_some_and(|expected| tokens_match(expected, &form.csrf_token)) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    let csrf_token = cookie_token.unwrap_or_default();
    let token = form.api_key.trim();
    let Some((principal, api_key_sha256)) = (!token.is_empty()).then(|| auth.api_keys.authenticate_with_digest(token)).flatten() else {
        return render_login(true, &next, &csrf_token, StatusCode::UNAUTHORIZED);
    };

    let now = auth.clock.now();
    let Some(expires_at) = now.checked_add_signed(chrono::Duration::seconds(i64::from(SESSION_MAX_AGE_SECS))) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Session expiry out of range.").into_response();
    };
    let session_id = mint_session_id();
    let new_session = NewUiSession {
        token_sha256: Sha256Hex::digest_bytes(session_id.as_bytes()),
        principal: principal.as_str().to_owned(),
        api_key_sha256,
        expires_at,
        created_at: now,
    };
    if let Err(err) = auth.session_store.create_session(&new_session).await {
        tracing::error!(error = %err, "failed to persist ui session");
        return (StatusCode::SERVICE_UNAVAILABLE, "Unable to create session; try again.").into_response();
    }

    let mut res = Redirect::to(&next).into_response();
    if let Ok(cookie) = HeaderValue::try_from(session_cookie_value(&session_id, request_is_https(&headers), Some(SESSION_MAX_AGE_SECS))) {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    res
}

/// `POST /ui/logout` — revokes the server-side session and clears the
/// cookie. Requires the session-bound CSRF token; origin is enforced by
/// middleware. Resolves the session once (this route sits outside `require_ui_auth`).
pub async fn logout(State(auth): State<AuthState>, headers: HeaderMap, Form(form): Form<LogoutForm>) -> Response {
    let Some((_, seed)) = authenticate_request(&headers, &auth).await else {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    };
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    if let Some(session_id) = cookie_session_id(&headers) {
        let token_sha256 = Sha256Hex::digest_bytes(session_id.as_bytes());
        if let Err(err) = auth.session_store.revoke_session(&token_sha256).await {
            tracing::warn!(error = %err, "failed to revoke ui session in store");
        }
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
/// (resolved once per request via [`SessionStore::resolve_session`] and checked
/// against the active key set). Principal always comes from the key store.
///
/// Unauthenticated page loads get the in-page login screen (never a
/// `WWW-Authenticate` challenge, so no native browser prompt); other
/// unauthenticated requests get a bare `401`.
pub async fn require_ui_auth(State(auth): State<AuthState>, mut req: Request, next: Next) -> Response {
    let resolved = authenticate_request(req.headers(), &auth).await;

    let Some((principal, seed)) = resolved else {
        // Script assets, the SSE stream, and non-browser clients get a bare
        // 401; only genuine page loads get the in-page login screen (no Accept
        // header means a browser page load, so it still gets the login page).
        let path = req.uri().path();
        let wants_html = req.headers().get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_none_or(|accept| accept.contains("text/html"));
        let is_asset_or_stream = std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
            || path.ends_with("/events")
            || path == "/ui/csrf";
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
        headers.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!same_origin(&headers));
        headers.insert(header::ORIGIN, HeaderValue::from_static("https://factory.internal"));
        assert!(same_origin(&headers));
        headers.remove(header::ORIGIN);
        assert!(same_origin(&headers));
    }

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        use axum::http::HeaderName;
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(HeaderName::from_bytes(name.as_bytes()).unwrap(), HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn same_origin_accepts_proxy_and_default_port_authorities() {
        // Direct request.
        assert!(same_origin(&headers_with(&[("host", "127.0.0.1:8888"), ("origin", "http://127.0.0.1:8888")])));
        // TLS-terminating proxy: public Origin/X-Forwarded-Host, internal Host.
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("origin", "https://factory.example.com"),
        ])));
        // Default port spelled on only one side.
        assert!(same_origin(&headers_with(&[("host", "factory.example.com:443"), ("origin", "https://factory.example.com")])));
        assert!(same_origin(&headers_with(&[("host", "factory.example.com"), ("origin", "https://factory.example.com:443")])));
        // Case, trailing dot, Referer userinfo, IPv6.
        assert!(same_origin(&headers_with(&[("host", "Factory.Example.COM."), ("origin", "https://factory.example.com")])));
        assert!(same_origin(&headers_with(&[("host", "127.0.0.1:8888"), ("referer", "http://alice@127.0.0.1:8888/ui/login")])));
        assert!(same_origin(&headers_with(&[("host", "[::1]:8888"), ("origin", "http://[::1]:8888")])));
        // No Origin/Referer (non-browser client) falls through.
        assert!(same_origin(&headers_with(&[("host", "127.0.0.1:8888")])));
        // Opaque origin carries no authority; the CSRF token check decides.
        assert!(same_origin(&headers_with(&[("host", "localhost:8888"), ("origin", "null")])));
        // Public port split into X-Forwarded-Port, explicit forwarded port wins.
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("x-forwarded-port", "8443"),
            ("origin", "https://factory.example.com:8443"),
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com:8443"),
            ("x-forwarded-port", "9999"),
            ("origin", "https://factory.example.com:8443"),
        ])));
        // RFC 7239 Forwarded host, quoted and unquoted.
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("forwarded", "for=203.0.113.1;proto=https;host=\"factory.example.com\""),
            ("origin", "https://factory.example.com"),
        ])));
        assert!(same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("forwarded", "host=factory.example.com:8443, for=203.0.113.1"),
            ("origin", "https://factory.example.com:8443"),
        ])));
    }

    #[test]
    fn same_origin_still_rejects_cross_origin() {
        assert!(!same_origin(&headers_with(&[("host", "127.0.0.1:8888"), ("origin", "https://evil.example")])));
        // Sibling subdomain is a different authority.
        assert!(!same_origin(&headers_with(&[("host", "factory.example.com"), ("origin", "https://evil.factory.example.com")])));
        // Non-default port mismatch.
        assert!(!same_origin(&headers_with(&[("host", "factory.example.com:8443"), ("origin", "https://factory.example.com")])));
        // A forwarded host that disagrees with Origin.
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("origin", "https://evil.example"),
        ])));
        // Forwarded host/port that disagrees with Origin.
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("x-forwarded-host", "factory.example.com"),
            ("x-forwarded-port", "8443"),
            ("origin", "https://factory.example.com"),
        ])));
        assert!(!same_origin(&headers_with(&[
            ("host", "127.0.0.1:8888"),
            ("forwarded", "host=other.example.com"),
            ("origin", "https://factory.example.com"),
        ])));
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
