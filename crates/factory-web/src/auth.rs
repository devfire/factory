mod cookies;
mod session;

use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::auth_service::{AuthError, AuthService, mint_session_id};
use factory_core::identity::{IdentityProvider, IdentityStore, SessionKind};
use factory_core::ports::Clock;
use secrecy::SecretString;
use serde::Deserialize;
use url::Url;

pub use crate::connect_flow::BrowserFlowState;
pub use crate::origin::reject_cross_origin_post;
pub(crate) use cookies::{
    append_cookie, clear_state_cookie_value, cookie_named, cookie_session_id, require_csrf,
    safe_next, session_cookie_value, start_session, state_cookie_value, tokens_match,
    verify_state_cookie,
};
pub use cookies::{csrf_matches, csrf_token_for};
pub(crate) use session::{
    authenticate_request, authenticate_request_full, session_store_unavailable,
};
pub use session::{csrf_endpoint, require_ui_auth, tenant_switch};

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
        let cookie = cookies::login_csrf_cookie_value(&seed, secure);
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
