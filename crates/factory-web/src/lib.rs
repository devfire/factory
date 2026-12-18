pub mod auth;
pub mod sse;
pub mod ui;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::error_handling::HandleErrorLayer;
use factory_api::{
    ApiState,
    handlers::health,
    middleware::{
        MAX_JSON_BODY_BYTES, handle_tower_error, make_http_span, request_id_middleware,
    },
};
use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::TraceLayer;

static CSP_HEADER: HeaderName = HeaderName::from_static("content-security-policy");
static X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
static REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
const STRICT_UI_CSP: &str = "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Shared state for embedded Web UI and SSE handlers.
#[derive(Clone)]
pub struct WebState {
    pub api: ApiState,
    pub cancel: CancellationToken,
    pub sse_slots: Arc<Semaphore>,
}

/// Installs the process-global Prometheus metrics recorder and returns its scrape handle.
///
/// # Errors
///
/// Returns `BuildError` if a global recorder is already installed or the
/// Prometheus recorder cannot be built and installed.
pub fn install_prometheus_recorder() -> Result<PrometheusHandle, BuildError> {

    PrometheusBuilder::new().install_recorder()
}

/// Mounts the embedded Web UI, SSE event stream, `/health/live`, `/health/ready`,
/// optional `/metrics`, and low-cardinality RED metrics middleware onto `api_router`.
pub fn mount_web_and_metrics(
    api_router: Router,
    api_state: ApiState,
    metrics_handle: Option<PrometheusHandle>,
    cancel: CancellationToken,
) -> Router {
    let auth_state = auth::AuthState {
        api_keys: Arc::clone(&api_state.api_keys),
        session_store: Arc::clone(&api_state.session_store),
        clock: Arc::clone(&api_state.clock),
    };
    let api_config = api_state.config.clone();
    let max_concurrency = api_config.max_concurrency.max(1);
    let request_timeout = api_config.request_timeout;

    // Trailing route layers are added outermost-last: security headers wrap
    // the auth layer, so the 401 login page carries CSP/nosniff headers, and
    // auth wraps the capacity pool, so unauthenticated floods never reach it.
    // Login submit alone is rate-limited (5 attempts/minute, 4 concurrent,
    // 5s) so credential spraying stays cheap to reject.
    let login_submit = Router::new()
        .route("/ui/login", post(auth::login_submit))
        .with_state(auth_state.clone())
        .route_layer(middleware::from_fn(auth::reject_cross_origin_post))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
        .route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(4))
                .layer(TimeoutLayer::new(Duration::from_secs(5))),
        )
        .route_layer(middleware::from_fn_with_state(LoginRateLimiter::new(), login_rate_limit))
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([header::AUTHORIZATION, header::COOKIE]))
        .route_layer(middleware::from_fn(request_id_middleware))
        .route_layer(middleware::from_fn(security_headers_middleware));

    let login_routes = Router::new()
        .route("/ui/login", get(auth::login_page))
        .route("/ui/logout", post(auth::logout))
        .route("/ui/login.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../templates/login.js"))
        }))
        .with_state(auth_state.clone())
        .route_layer(middleware::from_fn(auth::reject_cross_origin_post))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([header::AUTHORIZATION, header::COOKIE]))
        .route_layer(middleware::from_fn(request_id_middleware))
        .route_layer(middleware::from_fn(security_headers_middleware))
        .merge(login_submit);

    let web_state = WebState { api: api_state.clone(), cancel, sse_slots: Arc::new(Semaphore::new(sse::MAX_SSE_CONNECTIONS)) };

    // SSE is exempt from the per-request timeout (streams run until the run
    // closes) but still shares bounded concurrency/load-shedding, and auth.
    let sse_routes = Router::new()
        .route("/ui/runs/{run_id}/events", get(sse::stream_run_events))
        .with_state(web_state.clone())
        .route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(max_concurrency)),
        );

    let ui_routes = Router::new()
        .route("/ui", get(ui::index))
        .route("/ui/csrf", get(auth::csrf_endpoint))
        .route("/ui/workflows", get(ui::workflows).post(ui::create_workflow))
        .route("/ui/workflows/new", get(ui::workflow_new))
        .route("/ui/workflows/validate", post(ui::workflow_validate))
        .route("/ui/workflows/snapshots/{sha256}", get(ui::workflow_snapshot))
        .route("/ui/workflows/{workflow_id}", get(ui::workflow_detail))
        .route("/ui/workflows/{workflow_id}/edit", get(ui::workflow_edit))
        .route("/ui/workflows/{workflow_id}/revisions", post(ui::create_workflow_revision))
        .route("/ui/workflows/{workflow_id}/delete", post(ui::delete_workflow))
        .route("/ui/workflow-editor.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../templates/workflow-editor.js"))
        }))
        .route("/ui/dashboard.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../templates/dashboard.js"))
        }))
        .route("/ui/runs/{run_id}/pipeline", get(ui::pipeline))
        .route("/ui/runs/{run_id}", get(ui::run_detail))
        .route("/ui/runs/{run_id}/decision", post(ui::decide_approval))
        .with_state(web_state)
        .route_layer(middleware::from_fn(auth::reject_cross_origin_post))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
        .route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(max_concurrency))
                .layer(TimeoutLayer::new(request_timeout)),
        )
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([header::AUTHORIZATION, header::COOKIE]))
        .route_layer(middleware::from_fn(request_id_middleware))
        .merge(sse_routes)
        .route_layer(middleware::from_fn_with_state(auth_state, auth::require_ui_auth))
        .route_layer(middleware::from_fn(security_headers_middleware));

    let mut misc_routes = Router::new()
        .route("/", get(|| async { Redirect::to("/ui") }))
        .route("/health/live", get(health::healthz))
        .route("/health/ready", get(health::readyz).with_state(api_state));
    if let Some(handle) = metrics_handle {
        misc_routes = misc_routes.route("/metrics", get(prometheus_metrics).with_state(handle));
    }
    let misc_routes = misc_routes
        .route_layer(middleware::from_fn(security_headers_middleware))
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([header::AUTHORIZATION, header::COOKIE]))
        .route_layer(middleware::from_fn(request_id_middleware));

    api_router
        .merge(misc_routes)
        .merge(ui_routes)
        .merge(login_routes)
        .route_layer(middleware::from_fn(red_metrics_middleware))
}

/// Fixed-window, **per-pod** login throttle: at most 5 submits per peer key per
/// minute, keyed by the peer address (`unknown` when the connection has no peer
/// info, e.g. in-process tests). State is in-memory per process/router (not
/// shared across replicas behind a load balancer) and bounded by window expiry.
#[derive(Clone, Default)]
struct LoginRateLimiter {
    attempts: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl LoginRateLimiter {
    fn new() -> Self {
        Self::default()
    }

    fn allowed(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Evict expired windows so the map stays bounded by active peers
        // rather than every IP ever seen.
        attempts.retain(|_, (started, _)| now.duration_since(*started) < Duration::from_secs(60));
        let entry = attempts.entry(key.to_owned()).or_insert((now, 0));
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= 5
    }
}

async fn login_rate_limit(State(limiter): State<LoginRateLimiter>, req: Request, next: Next) -> Response {
    // Key by IP only: `SocketAddr::to_string()` includes the ephemeral
    // source port, which would give every connection its own bucket.
    let key = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map_or_else(|| "unknown".to_owned(), |info| info.0.ip().to_string());
    if limiter.allowed(&key) {
        next.run(req).await
    } else {
        (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests").into_response()
    }
}

async fn prometheus_metrics(State(handle): State<PrometheusHandle>) -> Response {
    let mut res = (StatusCode::OK, handle.render()).into_response();
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    res
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(CSP_HEADER.clone(), HeaderValue::from_static(STRICT_UI_CSP));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS.clone(), HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY.clone(), HeaderValue::from_static("no-referrer"));
    res
}

/// Records low-cardinality RED metrics (`method`, `route` template, `status_class`).
async fn red_metrics_middleware(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
    let route = req.extensions().get::<MatchedPath>().map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let start = Instant::now();
    let res = next.run(req).await;
    let status_class = match res.status().as_u16() {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    };
    metrics::counter!("factory_http_requests_total", "method" => method.clone(), "route" => route.clone(), "status_class" => status_class).increment(1);
    metrics::histogram!("factory_http_request_duration_seconds", "method" => method, "route" => route).record(start.elapsed().as_secs_f64());
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use chrono::{DateTime, TimeZone, Utc};
    use factory_api::auth::ApiKeyStore;
    use factory_core::error::StoreError;
    use factory_core::ids::Sha256Hex;
    use factory_core::ports::{Clock, NewUiSession, SessionStore, UiSession};
    use secrecy::SecretString;
    use tower::ServiceExt;

    #[derive(Default)]
    struct FakeSessionStore {
        rows: Mutex<HashMap<String, UiSession>>,
    }

    #[async_trait]
    impl SessionStore for FakeSessionStore {
        async fn create_session(&self, session: &NewUiSession) -> Result<(), StoreError> {
            self.rows.lock().unwrap().insert(
                session.token_sha256.as_str().to_owned(),
                UiSession {
                    principal: session.principal.clone(),
                    api_key_sha256: session.api_key_sha256.clone(),
                    expires_at: session.expires_at,
                },
            );
            Ok(())
        }

        async fn resolve_session(
            &self,
            token_sha256: &Sha256Hex,
            now: DateTime<Utc>,
        ) -> Result<Option<UiSession>, StoreError> {
            Ok(self
                .rows
                .lock()
                .unwrap()
                .get(token_sha256.as_str())
                .filter(|row| row.expires_at > now)
                .cloned())
        }

        async fn revoke_session(&self, token_sha256: &Sha256Hex) -> Result<(), StoreError> {
            self.rows.lock().unwrap().remove(token_sha256.as_str());
            Ok(())
        }

        async fn purge_expired_sessions(
            &self,
            now: DateTime<Utc>,
            _limit: u32,
        ) -> Result<u64, StoreError> {
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|_, row| row.expires_at > now);
            Ok(u64::try_from(before.saturating_sub(rows.len())).unwrap_or(u64::MAX))
        }
    }

    struct FakeClock(Mutex<DateTime<Utc>>);

    impl FakeClock {
        fn new() -> Self {
            Self(Mutex::new(Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap()))
        }

        fn advance_secs(&self, secs: i64) {
            let mut guard = self.0.lock().unwrap();
            *guard += chrono::Duration::seconds(secs);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.lock().unwrap()
        }
    }

    #[test]
    fn markdown_sanitizer_strips_xss_and_javascript_urls() {
        let md = "# Plan\n\n<script>alert(1)</script>\n\n[click](javascript:alert(2))\n\n<img src=x onerror=alert(3)>";
        let html = ui::SanitizedHtml::from_markdown(md);
        assert!(html.as_str().contains("<h1>Plan</h1>"));
        assert!(!html.as_str().contains("<script"));
        assert!(!html.as_str().contains("javascript:"));
        assert!(!html.as_str().contains("onerror"));
    }

    fn test_app_with(
        keys: Arc<ApiKeyStore>,
        session_store: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
    ) -> Router {
        let auth_state = auth::AuthState { api_keys: keys, session_store, clock };
        let login_routes = Router::new()
            .route("/ui/login", get(auth::login_page).post(auth::login_submit))
            .route("/ui/logout", post(auth::logout))
            .with_state(auth_state.clone())
            .route_layer(middleware::from_fn(security_headers_middleware));
        Router::new()
            .route("/ui", get(|| async { "ok" }))
            .route("/ui/dashboard.js", get(|| async { "//js" }))
            .route_layer(middleware::from_fn_with_state(auth_state, auth::require_ui_auth))
            .route_layer(middleware::from_fn(security_headers_middleware))
            .merge(login_routes)
    }

    fn test_app(keys: Arc<ApiKeyStore>) -> Router {
        test_app_with(keys, Arc::new(FakeSessionStore::default()), Arc::new(FakeClock::new()))
    }

    fn test_keys() -> Arc<ApiKeyStore> {
        Arc::new(ApiKeyStore::from_spec(&SecretString::from("alice:super-secret-token-12345678")).unwrap())
    }

    #[tokio::test]
    async fn ui_auth_and_security_headers_enforced() {
        let app = test_app(test_keys());

        // No WWW-Authenticate challenge: the browser must never show its
        // native prompt. Page loads get the in-page login screen instead.
        let unauth = app.clone().oneshot(Request::builder().uri("/ui").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth.headers().contains_key(header::WWW_AUTHENTICATE));
        // The 401 login page carries the security headers (they wrap auth).
        assert_eq!(unauth.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
        assert_eq!(unauth.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        let body = axum::body::to_bytes(unauth.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("login-card"), "expected login page, got: {body:.200}");
        assert!(body.contains("action=\"/ui/login\""));

        // Script assets get a bare 401, never the login page.
        let js = app.clone().oneshot(Request::builder().uri("/ui/dashboard.js").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(js.status(), StatusCode::UNAUTHORIZED);
        let js_body = axum::body::to_bytes(js.into_body(), usize::MAX).await.unwrap();
        assert_eq!(js_body.as_ref(), b"Unauthorized");

        // Non-page requests get a bare 401, still with no challenge header.
        let unauth_post = app.clone().oneshot(Request::builder().method("POST").uri("/ui").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth_post.headers().contains_key(header::WWW_AUTHENTICATE));

        let basic = format!("Basic {}", STANDARD.encode("ignored:super-secret-token-12345678"));
        let ok = app.oneshot(Request::builder().uri("/ui").header(header::AUTHORIZATION, basic).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
        assert_eq!(ok.headers().get(&X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    }

    #[tokio::test]
    async fn login_flow_sets_session_cookie_and_rejects_bad_keys() {
        let app = test_app(test_keys());
        // Obtain the pre-auth double-submit CSRF cookie + token from the
        // login page, as a browser would.
        let page = app.clone().oneshot(Request::builder().uri("/ui/login").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let csrf_cookie = page.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
        let csrf_token = csrf_cookie.split('=').nth(1).unwrap().to_owned();
        let form = |body: String| {
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &csrf_cookie)
                .body(axum::body::Body::from(body))
                .unwrap()
        };

        // No CSRF token: forbidden even before the key is checked.
        let no_csrf = app.clone().oneshot(form("api_key=super-secret-token-12345678&next=%2Fui".to_owned())).await.unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // Bad key: login page re-rendered with an error, no session cookie.
        let bad = app.clone().oneshot(form(format!("api_key=wrong-token&next=%2Fui&csrf_token={csrf_token}"))).await.unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        assert!(!bad.headers().contains_key(header::SET_COOKIE));
        let body = axum::body::to_bytes(bad.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8(body.to_vec()).unwrap().contains("login-error"));

        // Good key with an off-site `next`: lands on /ui, cookie is HttpOnly.
        let good = app.clone().oneshot(form(format!("api_key=super-secret-token-12345678&next=https%3A%2F%2Fevil.example&csrf_token={csrf_token}"))).await.unwrap();
        assert_eq!(good.status(), StatusCode::SEE_OTHER);
        assert_eq!(good.headers().get(header::LOCATION).unwrap(), "/ui");
        let cookie = good.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().to_owned();
        assert!(cookie.contains("factory_session="));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("super-secret-token-12345678"), "cookie must not carry the API key");

        // The cookie alone authenticates later page loads.
        let session_pair = cookie.split(';').next().unwrap().to_owned();
        let authed = app.clone().oneshot(Request::builder().uri("/ui").header(header::COOKIE, &session_pair).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        // Logout without the session-bound CSRF token is forbidden.
        let no_token = app.clone().oneshot(Request::builder().method("POST").uri("/ui/logout").header(header::COOKIE, &session_pair).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(axum::body::Body::from("csrf_token=forged")).unwrap()).await.unwrap();
        assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

        // Logout clears the cookie. The session-bound CSRF token is derived
        // from the opaque session ID (not the API key).
        let session_id = session_pair.split('=').nth(1).unwrap().to_owned();
        let logout_token = auth::csrf_token_for(&session_id);
        let out = app.oneshot(Request::builder().method("POST").uri("/ui/logout").header(header::COOKIE, &session_pair).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(axum::body::Body::from(format!("csrf_token={logout_token}"))).unwrap()).await.unwrap();
        assert_eq!(out.status(), StatusCode::SEE_OTHER);
        assert!(out.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().contains("Max-Age=0"));
    }

    #[tokio::test]
    async fn session_survives_across_pods_and_rejects_rotated_key_or_expiry() {
        let sessions = Arc::new(FakeSessionStore::default());
        let clock = Arc::new(FakeClock::new());
        let pod_a = test_app_with(test_keys(), Arc::clone(&sessions) as Arc<dyn SessionStore>, Arc::clone(&clock) as Arc<dyn Clock>);
        let pod_b = test_app_with(test_keys(), Arc::clone(&sessions) as Arc<dyn SessionStore>, Arc::clone(&clock) as Arc<dyn Clock>);

        let page = pod_a.clone().oneshot(Request::builder().uri("/ui/login").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let csrf_cookie = page.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
        let csrf_token = csrf_cookie.split('=').nth(1).unwrap().to_owned();
        let login = pod_a
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ui/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, &csrf_cookie)
                    .body(axum::body::Body::from(format!("api_key=super-secret-token-12345678&next=%2Fui&csrf_token={csrf_token}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::SEE_OTHER);
        let session_pair = login.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
        let raw_session_id = session_pair.split('=').nth(1).unwrap().to_owned();

        // Raw session ID must never be stored directly; only its SHA-256 digest.
        assert!(!sessions.rows.lock().unwrap().contains_key(&raw_session_id));
        assert!(sessions.rows.lock().unwrap().contains_key(Sha256Hex::digest_bytes(raw_session_id.as_bytes()).as_str()));

        // Pod B (different process/router) accepts the session minted by Pod A.
        let ok = pod_b.clone().oneshot(Request::builder().uri("/ui").header(header::COOKIE, &session_pair).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        // Pod C with rotated API key immediately rejects the session created by the old key.
        let rotated_keys = Arc::new(ApiKeyStore::from_spec(&SecretString::from("alice:rotated-replacement-token-9999")).unwrap());
        let pod_c = test_app_with(rotated_keys, Arc::clone(&sessions) as Arc<dyn SessionStore>, Arc::clone(&clock) as Arc<dyn Clock>);
        let rotated_res = pod_c.oneshot(Request::builder().uri("/ui").header(header::COOKIE, &session_pair).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(rotated_res.status(), StatusCode::UNAUTHORIZED);

        // Advancing the injected clock past 12h expires the session even with the original key.
        clock.advance_secs(43_200);
        let expired_res = pod_b.oneshot(Request::builder().uri("/ui").header(header::COOKIE, &session_pair).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(expired_res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn script_json_escapes_and_csrf_validate_endpoints_work() {
        let safe = ui::SafeScriptJson::from_value(&serde_json::json!({ "s": "</script>\u{2028}\u{2029}" })).unwrap();
        assert!(!safe.as_str().contains("</") && !safe.as_str().contains('\u{2028}') && !safe.as_str().contains('\u{2029}'));

        let auth_state = auth::AuthState { api_keys: test_keys(), session_store: Arc::new(FakeSessionStore::default()), clock: Arc::new(FakeClock::new()) };
        let app = Router::new()
            .route("/ui/csrf", get(auth::csrf_endpoint))
            .route("/ui/workflows/validate", post(ui::workflow_validate))
            .route_layer(middleware::from_fn_with_state(auth_state, auth::require_ui_auth));
        let unauth = app.clone().oneshot(Request::builder().uri("/ui/csrf").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let token = "super-secret-token-12345678";
        let csrf = auth::csrf_token_for(token);
        let ok = app.clone().oneshot(Request::builder().uri("/ui/csrf").header(header::AUTHORIZATION, format!("Bearer {token}")).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let val = app.oneshot(Request::builder().method("POST").uri("/ui/workflows/validate")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-csrf-token", csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(r#"{"yaml":"version: \"1\"\nname: d\nstart_at: S\nstates:\n  S: { type: succeed }\n"}"#)).unwrap()).await.unwrap();
        assert_eq!(val.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(val.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["valid"], true);
    }

    #[tokio::test]
    async fn login_page_emits_single_csrf_token_field() {
        // Regression: the template emitted `csrf_token` twice, which
        // `serde_urlencoded` rejects for the scalar `String` field (422).
        let app = test_app(test_keys());
        let page = app.oneshot(Request::builder().uri("/ui/login").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let body = axum::body::to_bytes(page.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(body.matches("name=\"csrf_token\"").count(), 1, "login form must carry exactly one csrf_token field");
    }

    #[tokio::test]
    async fn login_rate_limit_keys_by_ip_not_port() {
        // Regression: keying on `SocketAddr::to_string()` (incl. ephemeral
        // port) gave every connection a fresh bucket; keying on the absent
        // `ConnectInfo` ("unknown") shared one bucket across all users.
        let app = Router::new()
            .route("/ui/login", post(|| async { "ok" }))
            .route_layer(middleware::from_fn_with_state(LoginRateLimiter::new(), login_rate_limit));
        let req = |ip: &str, port: u16| {
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(ip.parse().unwrap(), port)))
                .body(axum::body::Body::empty())
                .unwrap()
        };
        for port in 40_000..40_005 {
            let res = app.clone().oneshot(req("203.0.113.7", port)).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "attempt from port {port}");
        }
        // Sixth attempt from the same IP on yet another port: over the limit.
        let res = app.clone().oneshot(req("203.0.113.7", 40_999)).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        // A different IP has its own bucket.
        let res = app.oneshot(req("198.51.100.9", 40_000)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[test]
    fn login_rate_limiter_evicts_expired_entries() {
        let limiter = LoginRateLimiter::new();
        limiter
            .attempts
            .lock()
            .unwrap()
            .insert("stale".to_owned(), (Instant::now() - Duration::from_secs(61), 5));
        assert!(limiter.allowed("fresh"));
        assert!(!limiter.attempts.lock().unwrap().contains_key("stale"), "expired window must be evicted");
    }
}
