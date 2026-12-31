//! Browser session authentication, `require_ui_auth` middleware, `/ui/csrf`,
//! and `/ui/tenant/switch`.

use axum::extract::{Extension, Form, FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Redirect, Response};
use factory_api::auth::hash_session_token;
use factory_api::auth_service::AuthError;
use factory_api::dto::TenantSwitchRequest;
use factory_api::error::ApiError;
use factory_api::handlers::ApiJson;
use factory_core::identity::{AuthContext, ResolvedSession, SessionKind};
use serde::Deserialize;

use super::cookies::{
    append_session_cookie, cookie_session_id, csrf_token_for, require_csrf, safe_next,
};
use super::{AuthState, CsrfToken, LoginError, render_login};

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
    Extension(csrf): Extension<CsrfToken>,
    Extension(context): Extension<AuthContext>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "csrf_token": csrf.0,
        "user_id": context.user_id,
        "tenant_id": context.tenant_id,
        "tenant_slug": context.tenant_slug,
        "draft_scope": format!("{}:{}", context.user_id, context.tenant_id),
    }))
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
/// planted by `github_callback` (resolved once per request via
/// `IdentityStore::resolve_session`). Bearer/Basic headers are not accepted.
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
