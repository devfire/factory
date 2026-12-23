pub mod auth;
pub mod llm_auth;
pub mod mcp_auth;
mod middleware;
pub mod oauth;
pub mod origin;
pub mod sse;
pub mod ui;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware as axum_mw;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use factory_api::{ApiState, handlers::health};
use factory_core::events::EventBus;
use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};
use tokio_util::sync::CancellationToken;

use crate::middleware::{
    LoginRateLimiter, css_asset, js_asset, login_rate_limit, red_metrics_middleware,
    security_headers_middleware, with_capacity_limits, with_observability_and_security,
    with_observability_layers, with_post_guards, with_skill_post_guards,
};

/// Shared state for embedded Web UI and SSE handlers.
#[derive(Clone)]
pub struct WebState {
    pub api: ApiState,
    pub event_bus: Arc<dyn EventBus>,
    pub cancel: CancellationToken,
    pub sse_quota: Arc<sse::SseQuota>,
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
#[allow(clippy::too_many_lines)]
pub fn mount_web_and_metrics(
    api_router: Router,
    api_state: ApiState,
    event_bus: Arc<dyn EventBus>,
    metrics_handle: Option<PrometheusHandle>,
    cancel: CancellationToken,
) -> Router {
    mount_web_and_metrics_with_mcp_oauth(
        api_router,
        api_state,
        event_bus,
        metrics_handle,
        cancel,
        None,
    )
}

/// Like [`mount_web_and_metrics`], but with the tenant OAuth flow store
/// wired so `/auth/mcp/*` browser connect/callback routes are live instead
/// of refusing with 503. Composition roots holding a store that implements
/// both MCP ports (e.g. `PgStore`) must use this variant.
#[allow(clippy::too_many_lines)]
pub fn mount_web_and_metrics_with_mcp_oauth(
    api_router: Router,
    api_state: ApiState,
    event_bus: Arc<dyn EventBus>,
    metrics_handle: Option<PrometheusHandle>,
    cancel: CancellationToken,
    mcp_oauth_flow_store: Option<Arc<dyn factory_core::mcp::McpOAuthFlowStore>>,
) -> Router {
    let auth_state = auth::AuthState {
        identity_store: Arc::clone(&api_state.identity_store),
        identity_provider: Arc::clone(&api_state.identity_provider),
        allowlist: Arc::clone(&api_state.allowlist),
        clock: Arc::clone(&api_state.clock),
        llm_provider_store: Some(Arc::clone(&api_state.llm_provider_store)),
        llm_enrollments: Arc::clone(&api_state.llm_enrollments),
        mcp_admin_store: Some(Arc::clone(&api_state.mcp_store)),
        mcp_oauth_flow_store,
        mcp_operator_clients: crate::mcp_auth::registry_from_env(),
        mcp_oauth_engine: crate::mcp_auth::default_engine(crate::mcp_auth::registry_from_env()),
        secret_sealer: api_state.secret_sealer.clone(),
        trusted_proxy_cidrs: Arc::new(api_state.config.trusted_proxy_cidrs.clone()),
        public_base_url: api_state.config.public_base_url.clone(),
    };
    let api_config = api_state.config.clone();
    let origin_policy = auth_state.origin_policy();
    let max_concurrency = api_config.max_concurrency.max(1);
    let request_timeout = api_config.request_timeout;

    // Trailing route layers are added outermost-last: security headers wrap
    // the auth layer, so the 401 login page carries CSP/nosniff headers, and
    // auth wraps the capacity pool, so unauthenticated floods never reach it.
    // Login submit alone is rate-limited (5 attempts/minute, 4 concurrent,
    // 5s) so credential spraying stays cheap to reject.
    // `canonical_loopback_redirect` is layered on the base routers
    // *before* `with_observability_and_security` wraps them, so its
    // redirects are traced, carry a request-id, and get security
    // headers instead of bypassing observability.
    let login_submit = with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .route("/auth/github", get(oauth::github_authorize))
                    .route("/auth/device/code", post(oauth::device_code))
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    )),
                origin_policy.clone(),
            ),
            4,
            Some(Duration::from_secs(5)),
        )
        .route_layer(axum_mw::from_fn_with_state(
            LoginRateLimiter::new(5, api_config.trusted_proxy_cidrs.clone()),
            login_rate_limit,
        )),
        origin_policy.clone(),
    );

    // Device-flow polling (`/auth/device/token`) is hit every few seconds by
    // the CLI while a human approves, so it gets its own, more generous
    // per-IP throttle (30/minute) on a separate limiter instance — sharing
    // the login-submit bucket would let one polling client exhaust it.
    let device_routes = with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .route("/auth/device/approve", post(oauth::device_approve))
                    .route("/auth/device/token", post(oauth::device_token))
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    )),
                origin_policy.clone(),
            ),
            max_concurrency,
            Some(request_timeout),
        )
        .route_layer(axum_mw::from_fn_with_state(
            LoginRateLimiter::new(30, api_config.trusted_proxy_cidrs.clone()),
            login_rate_limit,
        )),
        origin_policy.clone(),
    );

    // Unauthenticated login/callback/LLM-connect endpoints hit Postgres and
    // outbound OAuth providers, so they get the same bounded
    // concurrency/load-shedding/timeout pool as the authenticated UI routes
    // instead of running unbounded.
    let login_routes = with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .route("/ui/login", get(auth::login_page))
                    .route("/ui/logout", post(auth::logout))
                    .route("/auth/github/callback", get(oauth::github_callback))
                    .route("/auth/device", get(oauth::device_page))
                    .route("/auth/logout", post(oauth::bearer_logout))
                    .route("/auth/tenant/switch", post(oauth::tenant_switch))
                    .route("/auth/llm/{kind}/connect", post(llm_auth::connect))
                    .route(
                        "/auth/llm/connections/{id}/relogin",
                        post(llm_auth::relogin),
                    )
                    .route("/auth/llm/{kind}/callback", get(llm_auth::callback))
                    .route("/auth/mcp/{id}/connect", post(mcp_auth::connect))
                    .route("/auth/mcp/callback", get(mcp_auth::callback))
                    .route(
                        "/ui/app.css",
                        css_asset(include_str!("../templates/app.css")),
                    )
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    )),
                origin_policy.clone(),
            ),
            max_concurrency,
            Some(request_timeout),
        ),
        origin_policy.clone(),
    )
    .merge(device_routes)
    .merge(login_submit);

    let web_state = WebState {
        api: api_state.clone(),
        event_bus,
        cancel,
        sse_quota: Arc::new(sse::SseQuota::new()),
    };

    // SSE is exempt from the per-request timeout (streams run until the run
    // closes) but still shares bounded concurrency/load-shedding, and auth.
    // It gets its own `with_observability_layers`: merging SSE routes into
    // the already-wrapped UI router would leave them without sensitive-
    // header redaction, request-ids, and trace spans.
    let sse_routes = with_observability_layers(with_capacity_limits(
        Router::new()
            .route("/ui/events", get(sse::stream_runs))
            .route("/ui/workflows/events", get(sse::stream_workflows))
            .route("/ui/runs/{run_id}/events", get(sse::stream_run_events))
            .with_state(web_state.clone()),
        max_concurrency,
        None,
    ));

    let web_state_skills = web_state.clone();
    let ui_routes = with_observability_layers(with_capacity_limits(
        with_post_guards(
            Router::new()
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
                    "/ui/mcp-servers",
                    get(ui::list_mcp_servers).post(ui::create_mcp_server),
                )
                .route(
                    "/ui/mcp-servers/{id}/enabled",
                    post(ui::set_mcp_server_enabled),
                )
                .route(
                    "/ui/mcp-servers/{id}/clear-oauth",
                    post(ui::clear_mcp_oauth),
                )
                .route("/ui/mcp-servers/{id}/delete", post(ui::delete_mcp_server))
                .route(
                    "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/bind",
                    post(ui::bind_workflow_mcp),
                )
                .route(
                    "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/unbind",
                    post(ui::unbind_workflow_mcp),
                )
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
                    js_asset(include_str!("../templates/workflow-editor.js")),
                )
                .route(
                    "/ui/dashboard.js",
                    js_asset(include_str!("../templates/dashboard.js")),
                )
                .route("/ui/runs/{run_id}/pipeline", get(ui::pipeline))
                .route(
                    "/ui/runs/{run_id}/artifacts/{artifact_id}",
                    get(ui::artifact_detail),
                )
                .route(
                    "/ui/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
                    get(ui::download_task_log),
                )
                .route("/ui/runs/{run_id}", get(ui::run_detail))
                .route("/ui/runs/{run_id}/decision", post(ui::decide_approval))
                .with_state(web_state),
            origin_policy.clone(),
        ),
        max_concurrency,
        Some(request_timeout),
    ))
    .merge(sse_routes)
    .route_layer(axum_mw::from_fn_with_state(
        auth_state.clone(),
        auth::require_ui_auth,
    ))
    .route_layer(axum_mw::from_fn_with_state(
        origin_policy.clone(),
        security_headers_middleware,
    ));

    // Skill routes get their own body limit (see
    // `MAX_SKILL_FORM_BODY_BYTES`): the Markdown form is percent-encoded
    // `application/x-www-form-urlencoded`, so the shared 256 KiB guard
    // would reject valid 90–128 KiB skills with 413. They are kept out of
    // `ui_routes` so the tighter limit never applies to them; the decoded
    // 128 KiB cap is enforced again by `parse_skill_markdown`.
    let skill_routes = with_observability_and_security(
        with_capacity_limits(
            with_skill_post_guards(
                Router::new()
                    .route("/ui/skills", get(ui::list_skills).post(ui::create_skill))
                    .route("/ui/skills/new", get(ui::skill_new))
                    .route("/ui/skills/parse", post(ui::parse_skill_import))
                    .route("/ui/skills/{id}/delete", post(ui::delete_skill))
                    .route(
                        "/ui/skill-editor.js",
                        js_asset(include_str!("../templates/skill-editor.js")),
                    )
                    .with_state(web_state_skills),
                origin_policy.clone(),
            ),
            max_concurrency,
            Some(request_timeout),
        ),
        origin_policy.clone(),
    )
    .route_layer(axum_mw::from_fn_with_state(
        auth_state,
        auth::require_ui_auth,
    ));

    let mut misc_routes = Router::new()
        .route("/", get(|| async { Redirect::to("/ui") }))
        .route("/health/live", get(health::healthz))
        .route("/health/ready", get(health::readyz).with_state(api_state));
    if let Some(handle) = metrics_handle {
        misc_routes = misc_routes.route("/metrics", get(prometheus_metrics).with_state(handle));
    }
    let misc_routes = with_observability_and_security(misc_routes, origin_policy);

    api_router
        .merge(misc_routes)
        .merge(ui_routes)
        .merge(skill_routes)
        .merge(login_routes)
        .route_layer(axum_mw::from_fn(red_metrics_middleware))
}

async fn prometheus_metrics(State(handle): State<PrometheusHandle>) -> Response {
    let mut res = (StatusCode::OK, handle.render()).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Instant;

    use super::*;
    use crate::middleware::{
        CSP_HEADER, MAX_TRACKED_IPS, STRICT_UI_CSP, X_CONTENT_TYPE_OPTIONS, client_ip,
        loopback_csp, metric_method,
    };
    use async_trait::async_trait;
    use axum::extract::Request;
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
            mcp_admin_store: None,
            mcp_oauth_flow_store: None,
            mcp_operator_clients: Arc::new(
                factory_core::mcp_oauth::OperatorOAuthClientRegistry::empty(),
            ),
            mcp_oauth_engine: None,
            secret_sealer: None,
            trusted_proxy_cidrs: Arc::new(Vec::new()),
            public_base_url: None,
        }
    }

    fn test_app_with(store: Arc<InMemoryIdentityStore>, clock: Arc<dyn Clock>) -> Router {
        let auth_state = test_auth_state(store, clock);
        let policy = auth_state.origin_policy();
        let login_routes = Router::new()
            .route("/ui/login", get(auth::login_page))
            .route("/ui/logout", post(auth::logout))
            .with_state(auth_state.clone())
            .route_layer(axum_mw::from_fn_with_state(
                policy.clone(),
                security_headers_middleware,
            ));
        Router::new()
            .route("/ui", get(|| async { "ok" }))
            .route("/ui/dashboard.js", get(|| async { "//js" }))
            .route_layer(axum_mw::from_fn_with_state(
                auth_state,
                auth::require_ui_auth,
            ))
            .route_layer(axum_mw::from_fn_with_state(
                policy,
                security_headers_middleware,
            ))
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
            loopback_8888
                .contains("form-action 'self' http://127.0.0.1:8888 http://localhost:8888")
        );
        assert!(loopback_8888.contains("http: https:; frame-ancestors"));
        assert!(!loopback_8888.contains(":*"));
        // No explicit port in the authority: sources carry no port suffix.
        assert!(
            loopback_csp(None).contains("form-action 'self' http://127.0.0.1 http://localhost")
        );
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
            .route_layer(axum_mw::from_fn_with_state(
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
        let val = app.clone().oneshot(Request::builder().method("POST").uri("/ui/workflows/validate")
            .header(header::COOKIE, browser_cookie())
            .header("x-csrf-token", &csrf)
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

        // `ApiJson` returns structured RFC 9457 JSON (`detail`) on 422 instead
        // of axum's plain-text rejection, so `workflow-editor.js` parses it cleanly.
        let bad = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ui/workflows/validate")
                    .header(header::COOKIE, browser_cookie())
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(r#"{"unknown_field": true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bad_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(bad.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            bad_body["detail"].is_string(),
            "expected JSON detail: {bad_body}"
        );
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
        assert!(
            !body.contains("login.js"),
            "dead legacy login.js asset must not be referenced"
        );
    }

    #[tokio::test]
    async fn login_rate_limit_keys_by_ip_not_port() {
        // Regression: keying on `SocketAddr::to_string()` (incl. ephemeral
        // port) gave every connection a fresh bucket; keying on the absent
        // `ConnectInfo` ("unknown") shared one bucket across all users.
        let app = Router::new()
            .route("/ui/login", post(|| async { "ok" }))
            .route_layer(axum_mw::from_fn_with_state(
                LoginRateLimiter::new(5, Vec::new()),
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
        let limiter = LoginRateLimiter::new(5, Vec::new());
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

    #[test]
    fn login_rate_limiter_is_hard_capped() {
        let limiter = LoginRateLimiter::new(5, Vec::new());
        for i in 0..MAX_TRACKED_IPS {
            assert!(limiter.allowed(&format!("ip-{i}")));
        }
        assert_eq!(
            limiter.attempts.lock().unwrap().len(),
            MAX_TRACKED_IPS,
            "map must not grow past the cap"
        );
        // A new IP past the cap evicts an existing entry instead of growing.
        assert!(limiter.allowed("overflow"));
        assert_eq!(limiter.attempts.lock().unwrap().len(), MAX_TRACKED_IPS);
    }

    #[test]
    fn client_ip_ignores_forwarded_for_from_untrusted_peer() {
        // Spoofing guard: without a trusted-proxy CIDR the header is never
        // believed, so a client cannot pick its own bucket.
        let req = Request::builder()
            .uri("/ui/login")
            .header("x-forwarded-for", "203.0.113.9")
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                "198.51.100.1".parse().unwrap(),
                40_000,
            )))
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(client_ip(&req, &[]), "198.51.100.1");
        let untrusted = [factory_api::IpCidr::parse("10.0.0.0/8").unwrap()];
        assert_eq!(client_ip(&req, &untrusted), "198.51.100.1");
    }

    #[test]
    fn client_ip_resolves_forwarded_for_behind_trusted_proxy() {
        // Global-lockout regression: two clients behind one trusted proxy
        // must get distinct buckets, not share the proxy's.
        let trusted = [factory_api::IpCidr::parse("10.0.0.0/8").unwrap()];
        let req = |forwarded: &str| {
            Request::builder()
                .uri("/ui/login")
                .header("x-forwarded-for", forwarded)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                    "10.0.0.1".parse().unwrap(),
                    40_000,
                )))
                .body(axum::body::Body::empty())
                .unwrap()
        };
        assert_eq!(client_ip(&req("203.0.113.9"), &trusted), "203.0.113.9");
        assert_eq!(client_ip(&req("198.51.100.2"), &trusted), "198.51.100.2");
        // Trusted hops are skipped right-to-left; the first untrusted
        // address from the right is the client.
        assert_eq!(
            client_ip(&req("203.0.113.9, 10.0.0.2"), &trusted),
            "203.0.113.9"
        );
        // All hops trusted: the leftmost address is the client.
        assert_eq!(client_ip(&req("10.0.0.3, 10.0.0.2"), &trusted), "10.0.0.3");
    }

    #[test]
    fn metric_method_normalizes_unknown_methods() {
        assert_eq!(metric_method(&axum::http::Method::GET), "GET");
        assert_eq!(metric_method(&axum::http::Method::POST), "POST");
        assert_eq!(metric_method(&axum::http::Method::DELETE), "DELETE");
        // Arbitrary HTTP/1.1 method tokens must not mint new metric series.
        assert_eq!(
            metric_method(&axum::http::Method::from_bytes(b"BREW").unwrap()),
            "OTHER"
        );
        assert_eq!(
            metric_method(&axum::http::Method::from_bytes(b"X-CUSTOM-999").unwrap()),
            "OTHER"
        );
    }
}
