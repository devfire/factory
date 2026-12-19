pub mod auth;
pub mod llm_auth;
pub mod oauth;
pub mod origin;
pub mod sse;
pub mod ui;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use factory_api::{
    ApiState,
    handlers::health,
    middleware::{MAX_JSON_BODY_BYTES, handle_tower_error, make_http_span, request_id_middleware},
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

/// Loopback-dev variant: `'self'` is one exact origin, but a local server is
/// reached under several loopback aliases (`localhost`, `127.0.0.1`)
/// and previews/proxies may resolve relative actions against a different
/// alias than the page's origin — the browser then blocks e.g. the
/// OpenRouter connect form (`form-action 'self'` vs an absolute
/// `http://127.0.0.1:8888/...` destination). Explicitly allow every loopback
/// alias for `script-src`/`connect-src`, with the request's exact port
/// spelled out (some engines ignore `:*` wildcard-port sources).
/// `form-action` additionally allows `http:`/`https:` scheme sources:
/// engines disagree on IP-literal host-source matching, and the form
/// redirect chain ends at the provider's authorize URL — on a loopback dev
/// instance the form targets are this app's own endpoints, so the wider
/// form-action costs nothing there. Only served when the request's
/// effective host is loopback (see `origin::request_host_is_loopback`), so
/// public deployments keep the strict policy.
fn loopback_csp(port: Option<&str>) -> String {
    let suffix = port.map_or(String::new(), |p| format!(":{p}"));
    // No `[::1]` source: the CSP host-source grammar has no IPv6-literal
    // syntax, so engines reject it as an invalid source (console noise).
    // `[::1]` pages are covered by `'self'` for same-origin subresources.
    let mut sources = String::from("'self'");
    for scheme in ["http", "https"] {
        for host in ["127.0.0.1", "localhost"] {
            sources.push_str(&format!(" {scheme}://{host}{suffix}"));
        }
    }
    format!(
        "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; \
         font-src https://fonts.gstatic.com; script-src {sources}; connect-src {sources}; \
         form-action {sources} http: https:; frame-ancestors 'none'; base-uri 'none'"
    )
}

fn csp_for_request(headers: &axum::http::HeaderMap) -> std::borrow::Cow<'static, str> {
    if origin::request_host_is_loopback(headers) {
        let port = origin::effective_authority(headers)
            .and_then(|authority| origin::split_authority(&authority).1.map(str::to_owned));
        std::borrow::Cow::Owned(loopback_csp(port.as_deref()))
    } else {
        std::borrow::Cow::Borrowed(STRICT_UI_CSP)
    }
}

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
// Route assembly reads top-down (layer ordering is load-bearing); splitting
// it across helpers would scatter that ordering without simplifying any part.
#[allow(clippy::too_many_lines)]
pub fn mount_web_and_metrics(
    api_router: Router,
    api_state: ApiState,
    metrics_handle: Option<PrometheusHandle>,
    cancel: CancellationToken,
) -> Router {
    let auth_state = auth::AuthState {
        identity_store: Arc::clone(&api_state.identity_store),
        identity_provider: Arc::clone(&api_state.identity_provider),
        allowlist: Arc::clone(&api_state.allowlist),
        clock: Arc::clone(&api_state.clock),
        llm_provider_store: Some(Arc::clone(&api_state.llm_provider_store)),
        llm_enrollments: Arc::clone(&api_state.llm_enrollments),
        secret_sealer: api_state.secret_sealer.clone(),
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
        .route("/auth/github", get(oauth::github_authorize))
        .route("/auth/device/code", post(oauth::device_code))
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
        .route_layer(middleware::from_fn_with_state(
            LoginRateLimiter::new(),
            login_rate_limit,
        ))
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
        .route_layer(middleware::from_fn(request_id_middleware))
        .route_layer(middleware::from_fn(security_headers_middleware));

    let login_routes = Router::new()
        .route("/ui/login", get(auth::login_page))
        .route("/ui/logout", post(auth::logout))
        .route("/auth/github/callback", get(oauth::github_callback))
        .route("/auth/device", get(oauth::device_page))
        .route("/auth/device/approve", post(oauth::device_approve))
        .route("/auth/device/token", post(oauth::device_token))
        .route("/auth/logout", post(oauth::bearer_logout))
        .route("/auth/tenant/switch", post(oauth::tenant_switch))
        .route("/auth/llm/{kind}/connect", post(llm_auth::connect))
        .route(
            "/auth/llm/connections/{id}/relogin",
            post(llm_auth::relogin),
        )
        .route("/auth/llm/{kind}/callback", get(llm_auth::callback))
        .route(
            "/ui/login.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../templates/login.js"),
                )
            }),
        )
        .with_state(auth_state.clone())
        .route_layer(middleware::from_fn(auth::reject_cross_origin_post))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
        .route_layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .route_layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
        .route_layer(middleware::from_fn(request_id_middleware))
        .route_layer(middleware::from_fn(security_headers_middleware))
        .merge(login_submit)
        .layer(middleware::from_fn(origin::canonical_loopback_redirect));

    let web_state = WebState {
        api: api_state.clone(),
        cancel,
        sse_slots: Arc::new(Semaphore::new(sse::MAX_SSE_CONNECTIONS)),
    };

    // SSE is exempt from the per-request timeout (streams run until the run
    // closes) but still shares bounded concurrency/load-shedding, and auth.
    let sse_routes = Router::new()
        .route("/ui/events", get(sse::stream_runs))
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
        .route(
            "/ui/workflows",
            get(ui::workflows).post(ui::create_workflow),
        )
        .route("/ui/workflows/new", get(ui::workflow_new))
        .route("/ui/workflows/validate", post(ui::workflow_validate))
        .route(
            "/ui/workflows/snapshots/{sha256}",
            get(ui::workflow_snapshot),
        )
        .route("/ui/workflows/{workflow_id}", get(ui::workflow_detail))
        .route("/ui/workflows/{workflow_id}/edit", get(ui::workflow_edit))
        .route(
            "/ui/workflows/{workflow_id}/revisions",
            post(ui::create_workflow_revision),
        )
        .route(
            "/ui/workflows/{workflow_id}/delete",
            post(ui::delete_workflow),
        )
        .route("/ui/llm-providers", get(ui::list_llm_providers))
        .route(
            "/ui/llm-providers/{id}/disconnect",
            post(ui::disconnect_llm_provider),
        )
        .route(
            "/ui/llm-providers/{id}/enabled",
            post(ui::set_llm_provider_enabled),
        )
        .route(
            "/ui/workflow-editor.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../templates/workflow-editor.js"),
                )
            }),
        )
        .route(
            "/ui/dashboard.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../templates/dashboard.js"),
                )
            }),
        )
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
        .route_layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
        .route_layer(middleware::from_fn(request_id_middleware))
        .merge(sse_routes)
        .route_layer(middleware::from_fn_with_state(
            auth_state,
            auth::require_ui_auth,
        ))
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
        .route_layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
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
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Evict expired windows so the map stays bounded by active peers
        // rather than every IP ever seen.
        attempts.retain(|_, (started, _)| now.duration_since(*started) < Duration::from_secs(60));
        let entry = attempts.entry(key.to_owned()).or_insert((now, 0));
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= 5
    }
}

async fn login_rate_limit(
    State(limiter): State<LoginRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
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
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let csp = csp_for_request(req.headers());
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    // `csp` interpolates only a numeric port into fixed literals, so it is
    // always a valid header value; fall back to the strict policy if not.
    let csp_value = HeaderValue::try_from(csp.as_ref())
        .unwrap_or_else(|_| HeaderValue::from_static(STRICT_UI_CSP));
    headers.insert(CSP_HEADER.clone(), csp_value);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        X_CONTENT_TYPE_OPTIONS.clone(),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        REFERRER_POLICY.clone(),
        HeaderValue::from_static("no-referrer"),
    );
    res
}

/// Records low-cardinality RED metrics (`method`, `route` template, `status_class`).
async fn red_metrics_middleware(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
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
    use chrono::{DateTime, TimeZone, Utc};
    use factory_api::auth::{LoginAllowlist, hash_session_token};
    use factory_core::identity::{
        AuthenticatedIdentity, IdentityError, IdentityProvider, IdentityStore, ProviderKind,
        SessionKind,
    };
    use factory_core::identity_memory::InMemoryIdentityStore;
    use factory_core::ports::Clock;
    use tower::ServiceExt;
    use url::Url;

    const BROWSER_TOKEN: &str = "browser-session-token-12345678";

    struct FakeProvider;

    #[async_trait]
    impl IdentityProvider for FakeProvider {
        fn kind(&self) -> ProviderKind {
            ProviderKind::Github
        }
        fn authorize_url(&self, _state: &str, _challenge: &str) -> Url {
            Url::parse("https://github.com/login/oauth/authorize").unwrap()
        }
        async fn authenticate(
            &self,
            _code: &str,
            _verifier: &str,
        ) -> Result<AuthenticatedIdentity, IdentityError> {
            Err(IdentityError::ExchangeFailed)
        }
    }

    fn seed_browser(store: &InMemoryIdentityStore) {
        let now = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();
        let _alice_id = store.seed_session(
            "111",
            "alice",
            BROWSER_TOKEN,
            SessionKind::Browser,
            now + chrono::Duration::seconds(43_200),
            now,
        );
    }

    fn test_store() -> Arc<InMemoryIdentityStore> {
        let store = Arc::new(InMemoryIdentityStore::new());
        seed_browser(&store);
        store
    }

    fn browser_cookie() -> String {
        format!("factory_session={BROWSER_TOKEN}")
    }

    fn session_csrf() -> String {
        auth::csrf_token_for(hash_session_token(BROWSER_TOKEN).as_str())
    }

    struct FakeClock(Mutex<DateTime<Utc>>);

    impl FakeClock {
        fn new() -> Self {
            Self(Mutex::new(
                Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap(),
            ))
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

    fn test_auth_state(
        store: Arc<InMemoryIdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> auth::AuthState {
        auth::AuthState {
            identity_store: store,
            identity_provider: Arc::new(FakeProvider),
            allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
            clock,
            llm_provider_store: None,
            llm_enrollments: Arc::new(factory_core::llm_provider::LlmEnrollmentRegistry::new()),
            secret_sealer: None,
        }
    }

    fn test_app_with(store: Arc<InMemoryIdentityStore>, clock: Arc<dyn Clock>) -> Router {
        let auth_state = test_auth_state(store, clock);
        let login_routes = Router::new()
            .route("/ui/login", get(auth::login_page))
            .route("/ui/logout", post(auth::logout))
            .with_state(auth_state.clone())
            .route_layer(middleware::from_fn(security_headers_middleware));
        Router::new()
            .route("/ui", get(|| async { "ok" }))
            .route("/ui/dashboard.js", get(|| async { "//js" }))
            .route_layer(middleware::from_fn_with_state(
                auth_state,
                auth::require_ui_auth,
            ))
            .route_layer(middleware::from_fn(security_headers_middleware))
            .merge(login_routes)
    }

    fn test_app() -> Router {
        test_app_with(test_store(), Arc::new(FakeClock::new()))
    }

    #[tokio::test]
    async fn ui_auth_and_security_headers_enforced() {
        let app = test_app();

        // No WWW-Authenticate challenge: the browser must never show its
        // native prompt. Page loads get the in-page login screen instead.
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth.headers().contains_key(header::WWW_AUTHENTICATE));
        assert!(!unauth.headers().contains_key(header::SET_COOKIE));
        // The 401 login page carries the security headers (they wrap auth).
        assert_eq!(unauth.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
        assert_eq!(
            unauth.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = axum::body::to_bytes(unauth.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            body.contains("login-card"),
            "expected login page, got: {body:.200}"
        );
        assert!(
            body.contains("/auth/github?next="),
            "expected GitHub sign-in link, got: {body:.200}"
        );

        // Script assets get a bare 401, never the login page.
        let js = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/dashboard.js")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js.status(), StatusCode::UNAUTHORIZED);
        let js_body = axum::body::to_bytes(js.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(js_body.as_ref(), b"Unauthorized");

        // Non-page requests get a bare 401, still with no challenge header.
        let unauth_post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ui")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth_post.headers().contains_key(header::WWW_AUTHENTICATE));

        // Bearer/Basic headers no longer authenticate the UI (cookie only).
        let basic = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::AUTHORIZATION, "Basic invalid")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(basic.status(), StatusCode::UNAUTHORIZED);
        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, browser_cookie())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
        assert_eq!(
            ok.headers().get(&X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
    }

    #[tokio::test]
    async fn loopback_hosts_get_loopback_csp_public_hosts_stay_strict() {
        let app = test_app();
        let loopback_8888 = loopback_csp(Some("8888"));
        for (host, expected) in [
            ("127.0.0.1:8888", loopback_8888.as_str()),
            ("localhost:8888", loopback_8888.as_str()),
            ("[::1]:8888", loopback_8888.as_str()),
            ("factory.example.com", STRICT_UI_CSP),
            ("factory.example.com:8443", STRICT_UI_CSP),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/ui")
                        .header(header::HOST, host)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.headers().get(&CSP_HEADER).unwrap(),
                expected,
                "host {host}"
            );
        }
        // The loopback policy must actually cover the reported failure: a
        // form-action destination on a sibling loopback alias, with the
        // exact port (no `:*` wildcard some engines ignore) plus scheme
        // sources for engines that mishandle IP-literal host sources.
        assert!(
            loopback_8888.contains("form-action 'self' http://127.0.0.1:8888 http://localhost:8888")
        );
        assert!(loopback_8888.contains("http: https:; frame-ancestors"));
        assert!(!loopback_8888.contains(":*"));
        // No explicit port in the authority: sources carry no port suffix.
        assert!(loopback_csp(None).contains("form-action 'self' http://127.0.0.1 http://localhost"));
        // script/connect stay host-exact: no bare scheme sources there.
        assert!(!loopback_8888.contains("script-src 'self' http: https:"));
        assert!(!loopback_8888.contains("connect-src 'self' http: https:"));
    }

    #[tokio::test]
    async fn browser_cookie_authenticates_and_logout_requires_csrf() {
        let app = test_app();
        let cookie = browser_cookie();

        let authed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        let wrong = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, "factory_session=wrong-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let no_token = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ui/logout")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from("csrf_token=forged"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

        let out = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ui/logout")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(format!(
                        "csrf_token={}",
                        session_csrf()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out.status(), StatusCode::SEE_OTHER);
        assert!(
            out.headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );

        let again = app
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn session_survives_across_pods_and_rejects_revocation_or_expiry() {
        let store = test_store();
        let clock = Arc::new(FakeClock::new());
        let pod_a = test_app_with(store.clone(), Arc::clone(&clock) as Arc<dyn Clock>);
        let pod_b = test_app_with(store.clone(), Arc::clone(&clock) as Arc<dyn Clock>);
        let cookie = browser_cookie();

        // Pod B (different router) accepts the session minted for Pod A:
        // sessions are resolved from the shared store by token hash.
        let ok = pod_b
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        // Revocation immediately kills the session everywhere.
        store
            .revoke_session(&hash_session_token(BROWSER_TOKEN), clock.now())
            .await
            .unwrap();
        let revoked = pod_a
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);

        // A fresh store+clock: advancing past the 12h expiry also rejects.
        let store2 = test_store();
        let clock2 = Arc::new(FakeClock::new());
        let pod_c = test_app_with(store2, Arc::clone(&clock2) as Arc<dyn Clock>);
        clock2.advance_secs(43_200);
        let expired = pod_c
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn script_json_escapes_and_csrf_validate_endpoints_work() {
        let safe = ui::SafeScriptJson::from_value(
            &serde_json::json!({ "s": "</script>\u{2028}\u{2029}" }),
        )
        .unwrap();
        assert!(
            !safe.as_str().contains("</")
                && !safe.as_str().contains('\u{2028}')
                && !safe.as_str().contains('\u{2029}')
        );

        let auth_state = test_auth_state(test_store(), Arc::new(FakeClock::new()));
        let app = Router::new()
            .route("/ui/csrf", get(auth::csrf_endpoint))
            .route("/ui/workflows/validate", post(ui::workflow_validate))
            .route_layer(middleware::from_fn_with_state(
                auth_state,
                auth::require_ui_auth,
            ));
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/csrf")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let csrf = session_csrf();
        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/csrf")
                    .header(header::COOKIE, browser_cookie())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let val = app.oneshot(Request::builder().method("POST").uri("/ui/workflows/validate")
            .header(header::COOKIE, browser_cookie())
            .header("x-csrf-token", csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(r#"{"yaml":"version: \"1\"\nname: d\nstart_at: S\nstates:\n  S: { type: succeed }\n"}"#)).unwrap()).await.unwrap();
        assert_eq!(val.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(val.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["valid"], true);
    }

    #[tokio::test]
    async fn login_page_links_to_github_oauth() {
        let app = test_app();
        let page = app
            .oneshot(
                Request::builder()
                    .uri("/ui/login")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            body.contains("/auth/github"),
            "expected GitHub sign-in link, got: {body:.200}"
        );
        assert!(!body.contains("api_key"), "token login form must be gone");
    }

    #[tokio::test]
    async fn login_rate_limit_keys_by_ip_not_port() {
        // Regression: keying on `SocketAddr::to_string()` (incl. ephemeral
        // port) gave every connection a fresh bucket; keying on the absent
        // `ConnectInfo` ("unknown") shared one bucket across all users.
        let app = Router::new()
            .route("/ui/login", post(|| async { "ok" }))
            .route_layer(middleware::from_fn_with_state(
                LoginRateLimiter::new(),
                login_rate_limit,
            ));
        let req = |ip: &str, port: u16| {
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                    ip.parse().unwrap(),
                    port,
                )))
                .body(axum::body::Body::empty())
                .unwrap()
        };
        for port in 40_000..40_005 {
            let res = app.clone().oneshot(req("203.0.113.7", port)).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "attempt from port {port}");
        }
        // Sixth attempt from the same IP on yet another port: over the limit.
        let res = app
            .clone()
            .oneshot(req("203.0.113.7", 40_999))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        // A different IP has its own bucket.
        let res = app.oneshot(req("198.51.100.9", 40_000)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[test]
    fn login_rate_limiter_evicts_expired_entries() {
        let limiter = LoginRateLimiter::new();
        limiter.attempts.lock().unwrap().insert(
            "stale".to_owned(),
            (
                Instant::now()
                    .checked_sub(Duration::from_secs(61))
                    .expect("61s before now is representable"),
                5,
            ),
        );
        assert!(limiter.allowed("fresh"));
        assert!(
            !limiter.attempts.lock().unwrap().contains_key("stale"),
            "expired window must be evicted"
        );
    }
}
