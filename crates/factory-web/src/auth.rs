use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Extension, Form, FromRequest, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::auth_service::{AuthError, AuthService, IssuedSession, mint_session_id};
use factory_api::dto::TenantSwitchRequest;
use factory_api::error::ApiError;
use factory_api::handlers::ApiJson;
use factory_core::identity::{
    AuthContext, IdentityProvider, IdentityStore, ResolvedSession, SessionKind,
};
use factory_core::ports::Clock;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

pub use crate::connect_flow::BrowserFlowState;

/// Name of the `HttpOnly` cookie carrying the UI session.
pub const SESSION_COOKIE: &str = "factory_session";
/// Name of the OAuth state cookie planted by `GET /auth/github`.
pub const STATE_COOKIE: &str = "factory_oauth_state";
/// Name of the pre-session cookie the sign-in form's CSRF token is bound to.
pub const LOGIN_CSRF_COOKIE: &str = "factory_login_csrf";
/// Form field carrying the CSRF token on every state-changing UI POST.
pub const CSRF_FIELD: &str = "csrf_token";
pub(crate) const AUTH_REQUEST_TTL_SECS: i64 = 600;

/// Shared dependencies for Web UI authentication routes and middleware.
#[derive(Clone)]
pub struct AuthState {
    pub identity_store: Arc<dyn IdentityStore>,
    pub identity_provider: Option<Arc<dyn IdentityProvider>>,
    pub allowlist: Arc<LoginAllowlist>,
    pub clock: Arc<dyn Clock>,
    /// Local username/password login is enabled (`POST /ui/login/local`).
    pub local_login_enabled: bool,
    /// Trusted reverse-proxy CIDRs gating every forwarding header (see
    /// `crate::origin::OriginPolicy`).
    pub trusted_proxy_cidrs: Arc<Vec<factory_api::IpCidr>>,
    /// Canonical public origin anchoring authority/scheme checks, when set.
    pub public_base_url: Option<Url>,
}

impl AuthState {
    pub(crate) fn service(&self) -> AuthService {
        AuthService::new(Arc::clone(&self.identity_store), Arc::clone(&self.clock))
    }

    pub(crate) fn origin_policy(&self) -> crate::origin::OriginPolicy {
        crate::origin::OriginPolicy::new(
            (*self.trusted_proxy_cidrs).clone(),
            self.public_base_url.clone(),
        )
    }
}

#[derive(Template)]
#[template(path = "login.html")]
#[allow(clippy::struct_excessive_bools)]
struct LoginTemplate {
    error: bool,
    local_error: bool,
    next: String,
    next_encoded: String,
    local_login_enabled: bool,
    github_login_configured: bool,
    csrf_token: String,
}

/// Synchronizer CSRF token for an authenticated session, derived one-way
/// from the resolved session-token hash so a cross-origin attacker (who
/// never learns the raw token) cannot forge it. Inserted into request
/// extensions by `require_ui_auth` and rendered into every form.
#[derive(Debug, Clone)]
pub struct CsrfToken(pub String);

/// Which sign-in failure, if any, the login page explains. An enum so
/// the GitHub and local failures cannot be swapped by position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginError {
    None,
    Github,
    Local,
}

impl LoginError {
    fn is_github(self) -> bool {
        matches!(self, Self::Github)
    }
    fn is_local(self) -> bool {
        matches!(self, Self::Local)
    }
}

pub(crate) fn render_login(
    auth: &AuthState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    error: LoginError,
    next: &str,
    status: StatusCode,
) -> Response {
    render_login_opts(auth, headers, peer, error, next, status)
}

/// Renders the sign-in page. The local form's CSRF token is derived from the
/// [`LOGIN_CSRF_COOKIE`] the browser already holds, so several open sign-in
/// tabs stay valid together; a fresh cookie is planted only when it has none.
pub(crate) fn render_login_opts(
    auth: &AuthState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    error: LoginError,
    next: &str,
    status: StatusCode,
) -> Response {
    // Sanitize to a same-origin UI path and percent-encode so `&`/`#` in a
    // query/fragment cannot mangle the `?next=` parameter in login.html.
    // Hidden form field takes the raw path (the browser percent-encodes the
    // submission itself); only the GitHub link takes the encoded form.
    let next = safe_next(Some(next));
    let next_encoded = factory_core::percent_encoding::encode_rfc3986(next.as_bytes());
    let (csrf_seed, new_cookie) = if let Some(seed) = cookie_named(headers, LOGIN_CSRF_COOKIE) {
        (seed, None)
    } else {
        let seed = mint_session_id();
        let secure = auth.origin_policy().request_is_https(headers, peer);
        let cookie = login_csrf_cookie_value(&seed, secure);
        (seed, Some(cookie))
    };
    let template = LoginTemplate {
        error: error.is_github(),
        local_error: error.is_local(),
        next,
        next_encoded,
        local_login_enabled: auth.local_login_enabled,
        github_login_configured: auth.identity_provider.is_some(),
        csrf_token: csrf_token_for(&csrf_seed),
    };
    let mut res = match template.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (status, "Sign in to continue.").into_response(),
    };
    // Under the default `no-referrer` policy browsers send `Origin: null` even
    // for same-origin form posts, which `local_login` refuses.
    res.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    if auth.local_login_enabled
        && let Some(cookie) = new_cookie
    {
        append_cookie(&mut res, &cookie);
    }
    res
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
    expected.as_bytes().ct_eq(provided.as_bytes()).into()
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

pub use crate::origin::reject_cross_origin_post;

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
fn login_csrf_cookie_value(seed: &str, secure: bool) -> String {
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

/// Resolves the browser session cookie to the full [`ResolvedSession`]
/// plus the CSRF seed (the session token hash hex). Cookie-only: `/ui/*`
/// never accepts Bearer/Basic headers, and `/v1/*` never accepts cookies.
/// Callers that need the session's expiry (device approval, which caps
/// the minted CLI session at it) use this directly.
pub(crate) async fn authenticate_request_full(
    headers: &HeaderMap,
    auth: &AuthState,
) -> Result<Option<(ResolvedSession, String)>, factory_core::error::IdentityStoreError> {
    let Some(session_id) = cookie_session_id(headers) else {
        return Ok(None);
    };
    let token_sha256 = hash_session_token(&session_id);
    let now = auth.clock.now();
    let Some(record) = auth
        .identity_store
        .resolve_session(&token_sha256, now)
        .await?
    else {
        return Ok(None);
    };
    Ok((record.kind == SessionKind::Browser).then(|| (record, token_sha256.as_str().to_owned())))
}

/// Resolves the browser session cookie to an [`AuthContext`] plus the CSRF
/// seed (the session token hash hex). Cookie-only: `/ui/*` never accepts
/// Bearer/Basic headers, and `/v1/*` never accepts cookies.
pub(crate) async fn authenticate_request(
    headers: &HeaderMap,
    auth: &AuthState,
) -> Result<Option<(AuthContext, String)>, factory_core::error::IdentityStoreError> {
    Ok(authenticate_request_full(headers, auth)
        .await?
        .map(|(record, seed)| (record.context(), seed)))
}

/// A session-store outage is not a sign-out: answer 503 so page fetches
/// retry it instead of concluding the session is gone.
pub(crate) fn session_store_unavailable(err: &factory_core::error::IdentityStoreError) -> Response {
    tracing::error!(error = %err, "ui session lookup failed");
    ApiError::service_unavailable("session lookup failed; try again").into_response()
}

/// `GET /ui/csrf` — returns the active session's synchronizer CSRF token
/// plus the session's user/tenant scope so callers holding cross-request
/// state (notably the workflow editor's draft) can refuse to resume when
/// a re-authenticated session lands in a different tenant (#396).
pub async fn csrf_endpoint(
    axum::extract::Extension(csrf): axum::extract::Extension<CsrfToken>,
    axum::extract::Extension(context): axum::extract::Extension<AuthContext>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "csrf_token": csrf.0,
        "user_id": context.user_id,
        "tenant_id": context.tenant_id,
        "tenant_slug": context.tenant_slug,
        "draft_scope": format!("{}:{}", context.user_id, context.tenant_id),
    }))
}

/// `GET /ui/login` — the in-page sign-in screen. Already-authenticated
/// visitors are sent straight to their destination.
pub async fn login_page(
    State(auth): State<AuthState>,
    peer: crate::origin::MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let next = safe_next(query.next.as_deref());
    match authenticate_request(&headers, &auth).await {
        Ok(Some(_)) => return Redirect::to(&next).into_response(),
        Ok(None) => {}
        Err(err) => return session_store_unavailable(&err),
    }
    render_login(
        &auth,
        &headers,
        crate::origin::connect_peer(peer),
        if query.error {
            LoginError::Github
        } else {
            LoginError::None
        },
        &next,
        StatusCode::OK,
    )
}

#[derive(Debug, Deserialize)]
pub struct LocalLoginForm {
    username: String,
    password: String,
    next: Option<String>,
    #[serde(default)]
    csrf_token: String,
}

/// Login CSRF guard. There is no session to bind a token to yet, so the form's
/// token is bound to [`LOGIN_CSRF_COOKIE`]. Opaque origins are refused as well:
/// a sibling subdomain can plant that cookie, and a sandboxed frame would
/// otherwise hide its origin from the same-origin check.
fn refuse_forged_login(headers: &HeaderMap, csrf_token: &str) -> Option<Response> {
    if crate::origin::is_opaque_origin(headers) {
        return Some((StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response());
    }
    let valid = cookie_named(headers, LOGIN_CSRF_COOKIE)
        .is_some_and(|seed| tokens_match(&csrf_token_for(&seed), csrf_token));
    (!valid).then(|| {
        (
            StatusCode::FORBIDDEN,
            "CSRF validation failed. Reload the sign-in page and try again.",
        )
            .into_response()
    })
}

/// `POST /ui/login/local` — local username/password sign-in (no GitHub).
/// Rate-limited with the other login-submit routes (see router). Unknown
/// user and wrong password return the identical page and take comparable
/// time (dummy-hash verification), so accounts cannot be enumerated.
/// On success this mints the same browser session as the GitHub callback.
pub async fn local_login(
    State(auth): State<AuthState>,
    peer: crate::origin::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<LocalLoginForm>,
) -> Response {
    let next = safe_next(form.next.as_deref());
    if !auth.local_login_enabled {
        return (StatusCode::NOT_FOUND, "Local login is not enabled.").into_response();
    }
    if let Some(refusal) = refuse_forged_login(&headers, &form.csrf_token) {
        return refusal;
    }
    let peer = crate::origin::connect_peer(peer);
    let fail = |auth: &AuthState| {
        render_login_opts(
            auth,
            &headers,
            peer,
            LoginError::Local,
            &next,
            StatusCode::UNAUTHORIZED,
        )
    };
    let session = match auth
        .service()
        .local_login(
            &form.username,
            SecretString::from(form.password),
            SessionKind::Browser,
        )
        .await
    {
        Ok(session) => session,
        Err(AuthError::InvalidCredentials) => return fail(&auth),
        Err(err) => {
            tracing::error!(error = %err, "local login failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign in unavailable; try again.",
            )
                .into_response();
        }
    };
    let secure = auth.origin_policy().request_is_https(&headers, peer);
    start_session(&session, secure, &next)
}

/// `POST /ui/logout` — revokes the server-side session and clears the
/// cookie. Requires the session-bound CSRF token; origin is enforced by
/// middleware. Resolves the session once (this route sits outside `require_ui_auth`).
pub async fn logout(
    State(auth): State<AuthState>,
    peer: crate::origin::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    let seed = match authenticate_request(&headers, &auth).await {
        Ok(Some((_, seed))) => seed,
        Ok(None) => {
            return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
        }
        Err(err) => return session_store_unavailable(&err),
    };
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "CSRF validation failed.").into_response();
    }
    let mut revoke_failed = false;
    if let Some(session_id) = cookie_session_id(&headers)
        && let Err(err) = auth
            .identity_store
            .revoke_session(&hash_session_token(&session_id), auth.clock.now())
            .await
    {
        tracing::warn!(error = %err, "failed to revoke ui session in store");
        revoke_failed = true;
    }
    let secure = auth
        .origin_policy()
        .request_is_https(&headers, crate::origin::connect_peer(peer));
    // The cookie is cleared either way, but a failed revoke must not be
    // reported as a successful sign-out: the session may still be active.
    let mut res = if revoke_failed {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-out could not be confirmed: the session may still be active. Try again.",
        )
            .into_response()
    } else {
        Redirect::to("/ui/login").into_response()
    };
    if let Ok(cookie) = HeaderValue::try_from(session_cookie_value("", secure, None)) {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    append_cookie(&mut res, &clear_state_cookie_value(secure));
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantSwitchForm {
    slug: String,
    #[serde(default)]
    csrf_token: String,
    #[serde(default)]
    next: Option<String>,
}

fn is_media_type(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mt| mt.trim().eq_ignore_ascii_case(expected))
}

/// `POST /ui/tenant/switch` — rotates the authenticated browser session onto
/// another of the caller's tenants (by slug or UUID), preserving the original
/// session expiry. Accepts either `application/x-www-form-urlencoded` (with
/// `csrf_token` field, returning `303 See Other` to a sanitized UI path) or
/// `application/json` (with `X-CSRF-Token` header, returning `200 OK` JSON).
/// The rotated session token is delivered solely via `Set-Cookie`
/// (`HttpOnly; SameSite=Lax; Path=/`, plus `Secure` over HTTPS) and never
/// appears in the response body.
///
/// # Errors
///
/// Returns [`ApiError`] (`401`, `403`, `404`, `415`, `422`, or `500`).
pub async fn tenant_switch(
    State(auth): State<AuthState>,
    peer: crate::origin::MaybeConnectInfo,
    Extension(csrf): Extension<CsrfToken>,
    headers: HeaderMap,
    req: Request,
) -> Result<Response, ApiError> {
    let Some(old_session) = cookie_session_id(&headers) else {
        return Err(ApiError::from(AuthError::Unauthenticated));
    };
    let (slug, next, wants_json) = if is_media_type(&headers, "application/json") {
        require_csrf(
            &csrf,
            headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
        )?;
        let ApiJson(body) = ApiJson::<TenantSwitchRequest>::from_request(req, &()).await?;
        if !body.is_within_bounds() {
            return Err(ApiError::unprocessable("slug must be 1 to 128 characters"));
        }
        (body.slug, None, true)
    } else if is_media_type(&headers, "application/x-www-form-urlencoded") {
        let Form(form) = Form::<TenantSwitchForm>::from_request(req, &())
            .await
            .map_err(|err| ApiError::bad_request(err.body_text()))?;
        require_csrf(&csrf, Some(&form.csrf_token))?;
        let request = TenantSwitchRequest { slug: form.slug };
        if !request.is_within_bounds() {
            return Err(ApiError::unprocessable("slug must be 1 to 128 characters"));
        }
        (request.slug, form.next, false)
    } else {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "urn:factory:error:unsupported-media-type",
            "Unsupported Media Type",
            "expected application/x-www-form-urlencoded or application/json",
        ));
    };

    let switched = auth
        .service()
        .switch_tenant(
            &hash_session_token(&old_session),
            SessionKind::Browser,
            &slug,
        )
        .await?;
    let secure = auth
        .origin_policy()
        .request_is_https(&headers, crate::origin::connect_peer(peer));
    let mut res = if wants_json {
        Json(serde_json::json!({
            "tenant_slug": switched.tenant_slug,
            "expires_in": switched.session.expires_in,
        }))
        .into_response()
    } else {
        Redirect::to(&safe_next(next.as_deref())).into_response()
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    append_session_cookie(&mut res, &switched.session, secure);
    Ok(res)
}

/// Authenticates UI/SSE requests via the opaque `factory_session` cookie
/// planted by [`github_callback`] (resolved once per request via
/// [`IdentityStore::resolve_session`]). Bearer/Basic headers are not accepted.
///
/// Unauthenticated page loads get the in-page login screen (never a
/// `WWW-Authenticate` challenge, so no native browser prompt); other
/// unauthenticated requests get a `401` problem document.
pub async fn require_ui_auth(
    State(auth): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    let resolved = match authenticate_request(req.headers(), &auth).await {
        Ok(resolved) => resolved,
        Err(err) => return session_store_unavailable(&err),
    };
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
            return render_login(
                &auth,
                req.headers(),
                crate::origin::peer_ip(&req),
                LoginError::None,
                &destination,
                StatusCode::UNAUTHORIZED,
            );
        }
        // Problem details like `/v1`, but with no `WWW-Authenticate`
        // challenge: these callers authenticate with a cookie.
        let mut err = ApiError::unauthorized("invalid or expired session token");
        err.www_authenticate_bearer = false;
        return err.into_response();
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
        let policy = crate::origin::OriginPolicy::new(Vec::new(), None);
        headers.insert(header::HOST, HeaderValue::from_static("factory.internal"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://evil.example"),
        );
        assert!(!policy.same_origin(&headers, None));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://factory.internal"),
        );
        assert!(policy.same_origin(&headers, None));
        headers.remove(header::ORIGIN);
        assert!(policy.same_origin(&headers, None));
    }
}
