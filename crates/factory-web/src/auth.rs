use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use factory_api::auth::{LoginAllowlist, extract_bearer_token, hash_session_token};
use factory_core::identity::{
    AuthContext, IdentityProvider, IdentityStore, ResolvedSession, SessionKind,
};
use factory_core::ids::Sha256Hex;
use factory_core::llm_crypto::SecretEncryption;
use factory_core::llm_provider::{LlmEnrollmentRegistry, LlmProviderStore};
use factory_core::mcp::{McpAdminStore, McpOAuthFlowStore};
use factory_core::mcp_oauth::OperatorOAuthClientRegistry;
use factory_core::ports::Clock;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

/// Name of the `HttpOnly` cookie carrying the UI session.
pub const SESSION_COOKIE: &str = "factory_session";
/// Name of the OAuth state cookie planted by `GET /auth/github`.
pub const STATE_COOKIE: &str = "factory_oauth_state";
/// Name of the pre-session cookie the sign-in form's CSRF token is bound to.
pub const LOGIN_CSRF_COOKIE: &str = "factory_login_csrf";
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
    /// MCP admin store (from `ApiState::mcp_store`); `None` disables MCP UI actions.
    pub mcp_admin_store: Option<Arc<dyn McpAdminStore>>,
    /// MCP OAuth flow store; set only by composition roots that can supply
    /// the flow port distinct from the admin port. `None` disables connect.
    pub mcp_oauth_flow_store: Option<Arc<dyn McpOAuthFlowStore>>,
    /// In-memory operator OAuth client profiles (secrets never persisted).
    pub mcp_operator_clients: Arc<OperatorOAuthClientRegistry>,
    /// Discovery/DCR/exchange engine; `None` disables MCP connect.
    pub mcp_oauth_engine: Option<Arc<dyn crate::mcp_auth::McpOAuthEngine>>,
    /// Local username/password login is enabled (`POST /ui/login/local`).
    pub local_login_enabled: bool,
    /// GitHub OAuth login is enabled (a real provider is configured).
    pub github_login_enabled: bool,
    /// Serve-side HPKE sealer (public key only); `None` disables the
    /// `/auth/llm/*` routes with 503.
    pub secret_sealer: Option<SecretEncryption>,
    /// Trusted reverse-proxy CIDRs gating every forwarding header (see
    /// `crate::origin::OriginPolicy`).
    pub trusted_proxy_cidrs: Arc<Vec<factory_api::IpCidr>>,
    /// Canonical public origin anchoring authority/scheme checks, when set.
    pub public_base_url: Option<Url>,
}

impl AuthState {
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
    local_login_enabled: bool,
    github_login_enabled: bool,
    csrf_token: String,
}

/// Synchronizer CSRF token for an authenticated session, derived one-way
/// from the resolved session-token hash so a cross-origin attacker (who
/// never learns the raw token) cannot forge it. Inserted into request
/// extensions by `require_ui_auth` and rendered into every form.
#[derive(Debug, Clone)]
pub struct CsrfToken(pub String);

pub(crate) fn render_login(
    auth: &AuthState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    error: bool,
    next: &str,
    status: StatusCode,
) -> Response {
    render_login_opts(auth, headers, peer, error, false, next, status)
}

/// Renders the sign-in page. The local form's CSRF token is derived from the
/// [`LOGIN_CSRF_COOKIE`] the browser already holds, so several open sign-in
/// tabs stay valid together; a fresh cookie is planted only when it has none.
pub(crate) fn render_login_opts(
    auth: &AuthState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    error: bool,
    local_error: bool,
    next: &str,
    status: StatusCode,
) -> Response {
    // Sanitize to a same-origin UI path and percent-encode so `&`/`#` in a
    // query/fragment cannot mangle the `?next=` parameter in login.html.
    let next = crate::oauth::percent_encode(&safe_next(Some(next)));
    let (csrf_seed, new_cookie) = if let Some(seed) = cookie_named(headers, LOGIN_CSRF_COOKIE) {
        (seed, None)
    } else {
        let seed = mint_session_id();
        let secure = auth.origin_policy().request_is_https(headers, peer);
        let cookie = login_csrf_cookie_value(&seed, secure);
        (seed, Some(cookie))
    };
    let template = LoginTemplate {
        error,
        local_error,
        next,
        local_login_enabled: auth.local_login_enabled,
        github_login_enabled: auth.github_login_enabled,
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

pub(crate) struct OAuthPkce {
    pub(crate) state: String,
    pub(crate) state_sha256: Sha256Hex,
    pub(crate) verifier: SecretString,
    pub(crate) challenge: String,
}

impl OAuthPkce {
    pub(crate) fn generate() -> Self {
        let state = mint_session_id();
        let verifier = SecretString::from(mint_session_id());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose_secret().as_bytes()));
        let state_sha256 = hash_session_token(&state);
        Self {
            state,
            state_sha256,
            verifier,
            challenge,
        }
    }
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
    peer: crate::origin::MaybeConnectInfo,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let next = safe_next(query.next.as_deref());
    if authenticate_request(&headers, &auth).await.is_some() {
        return Redirect::to(&next).into_response();
    }
    render_login(
        &auth,
        &headers,
        crate::origin::connect_peer(peer),
        query.error,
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

/// Checks `password` against the stored hash, or against a dummy hash when the
/// account does not exist so both cases take comparable time.
async fn verify_local_password(stored: Option<String>, password: String) -> bool {
    let account_exists = stored.is_some();
    // Argon2 is deliberately expensive: keep it off the async executor.
    tokio::task::spawn_blocking(move || {
        let phc = stored
            .as_deref()
            .unwrap_or_else(|| factory_core::local_auth::dummy_password_hash());
        factory_core::local_auth::verify_password(&password, phc)
    })
    .await
    .unwrap_or(false)
        && account_exists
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
            false,
            true,
            &next,
            StatusCode::UNAUTHORIZED,
        )
    };
    let Some(username) = factory_core::local_auth::normalize_username(&form.username) else {
        return fail(&auth);
    };
    if form.password.chars().count() > 128 {
        return fail(&auth);
    }
    let stored = match auth.identity_store.local_password_hash(&username).await {
        Ok(hash) => hash,
        Err(err) => {
            tracing::error!(error = %err, "local credential lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign in unavailable; try again.",
            )
                .into_response();
        }
    };
    if !verify_local_password(stored, form.password).await {
        return fail(&auth);
    }
    let now = auth.clock.now();
    let outcome = match auth
        .identity_store
        .sync_login(
            factory_core::identity::ProviderKind::Local.as_str(),
            &factory_core::identity::ExternalIdentity {
                subject: username.clone(),
                login: username,
                email: None,
            },
            &[],
            now,
        )
        .await
    {
        Ok(o) => o,
        Err(err) => {
            tracing::error!(error = %err, "local login membership sync failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign in unavailable; try again.",
            )
                .into_response();
        }
    };
    let Some(expires_at) =
        now.checked_add_signed(chrono::Duration::seconds(i64::from(SESSION_MAX_AGE_SECS)))
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Session expiry out of range.",
        )
            .into_response();
    };
    let session_id = mint_session_id();
    let new_session = factory_core::identity::NewSession {
        token_sha256: hash_session_token(&session_id),
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        kind: SessionKind::Browser,
        expires_at,
        created_at: now,
    };
    if let Err(err) = auth.identity_store.create_session(&new_session).await {
        tracing::error!(error = %err, "failed to persist local browser session");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in unavailable; try again.",
        )
            .into_response();
    }
    let secure = auth.origin_policy().request_is_https(&headers, peer);
    let mut res = Redirect::to(&next).into_response();
    append_cookie(
        &mut res,
        &session_cookie_value(&session_id, secure, Some(SESSION_MAX_AGE_SECS)),
    );
    res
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
    let secure = auth
        .origin_policy()
        .request_is_https(&headers, crate::origin::connect_peer(peer));
    let mut res = Redirect::to("/ui/login").into_response();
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
            return render_login(
                &auth,
                req.headers(),
                crate::origin::peer_ip(&req),
                false,
                &destination,
                StatusCode::UNAUTHORIZED,
            );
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
