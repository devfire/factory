pub mod auth;
mod connect_flow;
mod forge_auth;
pub mod llm_auth;
pub mod mcp_auth;
mod middleware;
pub mod oauth;
pub mod sse;
pub mod ui;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware as axum_mw;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{MethodRouter, get, post};
use factory_api::ApiState;
use factory_api::middleware::{LoginRateLimiter, MAX_JSON_BODY_BYTES};
pub use factory_api::origin;
use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;

use crate::middleware::{
    css_asset, js_asset, login_rate_limit, red_metrics_middleware, security_headers_middleware,
    svg_asset, with_capacity_limits, with_observability_and_security, with_observability_layers,
    with_post_guards, with_skill_post_guards,
};

/// Paths outside `/ui` that only a browser (or a scraper, for `/metrics`)
/// uses. Exact matches, so that `/auth/device` does not admit the API's
/// `/auth/device/code` and `/auth/device/token`.
const BROWSER_PATHS: [&str; 15] = [
    "/",
    "/metrics",
    "/auth/github",
    "/auth/github/callback",
    "/auth/device",
    "/auth/device/approve",
    "/auth/forge/github/callback",
    "/auth/forge/github/connect",
    "/auth/forge/github/install",
    "/auth/forge/github/setup",
    "/auth/llm/{kind}/connect",
    "/auth/llm/connections/{id}/relogin",
    "/auth/llm/{kind}/callback",
    "/auth/mcp/{id}/connect",
    "/auth/mcp/callback",
];

/// The only way this crate adds a route (see `clippy.toml`): API routes belong
/// in `factory-api`, where they are part of the `OpenAPI` contract.
pub trait UiRoute {
    type State;

    /// `Router::route` for browser paths.
    ///
    /// # Panics
    ///
    /// Panics while the router is built if `path` is neither under `/ui` nor a
    /// listed browser path.
    #[must_use]
    fn ui_route(self, path: &str, method_router: MethodRouter<Self::State>) -> Self;
}

impl<S: Clone + Send + Sync + 'static> UiRoute for Router<S> {
    type State = S;

    #[expect(clippy::disallowed_methods, reason = "the one checked route helper")]
    fn ui_route(self, path: &str, method_router: MethodRouter<S>) -> Self {
        assert!(
            path == "/ui" || path.starts_with("/ui/") || BROWSER_PATHS.contains(&path),
            "`{path}` is not a browser path; API routes belong in factory-api"
        );
        self.route(path, method_router)
    }
}

/// Shared state for embedded Web UI and SSE handlers.
#[derive(Clone)]
pub struct WebState {
    pub api: ApiState,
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

/// Router exposing only `GET /metrics`. It is unauthenticated: serve it on a
/// private listener, never merged into the application router.
pub fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new()
        .ui_route("/metrics", get(prometheus_metrics))
        .with_state(handle)
}

/// Mounts the embedded Web UI, SSE event stream,
/// and low-cardinality RED metrics middleware onto `api_router`.
#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
pub fn mount_web_and_metrics(api_router: Router, api_state: ApiState) -> Router {
    let login = api_state.browser_login();
    let auth_state = auth::AuthState {
        identity_store: login.identity_store,
        identity_provider: login.identity_provider,
        allowlist: login.allowlist,
        clock: login.clock,
        local_login_enabled: api_state.config.local_login_enabled,
        github_login_enabled: api_state.config.github_login_enabled,
        trusted_proxy_cidrs: Arc::new(api_state.config.trusted_proxy_cidrs.clone()),
        public_base_url: api_state.config.public_base_url.clone(),
    };
    let api_config = api_state.config.clone();
    let origin_policy = auth_state.origin_policy();
    let max_concurrency = api_config.max_concurrency.max(1);
    let request_timeout = api_config.request_timeout;
    // One semaphore per surface: `--max-concurrency` bounds the server as a
    // whole per surface, not per route. Authenticated UI and SSE share the
    // authenticated pool; login/callback/device approval share the
    // unauthenticated pool; the login-submit pool stays separate and small
    // so credential spraying cannot spend authenticated capacity. Health
    // probes never touch a pool (see `factory-api`).
    let authenticated_pool = Arc::new(Semaphore::new(max_concurrency));
    let unauthenticated_pool = Arc::new(Semaphore::new(max_concurrency));
    let login_submit_pool = Arc::new(Semaphore::new(4));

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
                    .ui_route("/auth/github", get(oauth::github_authorize))
                    .ui_route("/ui/login/local", post(auth::local_login))
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    ))
                    .route_layer(axum_mw::from_fn_with_state(
                        api_config.login_rate_limiter(),
                        login_rate_limit,
                    )),
                origin_policy.clone(),
            ),
            login_submit_pool.clone(),
            Some(Duration::from_secs(5)),
        ),
        origin_policy.clone(),
    );

    // Device approval keeps its own per-IP throttle (30/minute): sharing the
    // login-submit bucket would let approvals lock users out of signing in.
    let device_routes = with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .ui_route("/auth/device/approve", post(oauth::device_approve))
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    ))
                    .route_layer(axum_mw::from_fn_with_state(
                        LoginRateLimiter::new(30, api_config.trusted_proxy_cidrs.clone()),
                        login_rate_limit,
                    )),
                origin_policy.clone(),
            ),
            unauthenticated_pool.clone(),
            Some(request_timeout),
        ),
        origin_policy.clone(),
    );

    let browser_flows = auth::BrowserFlowState {
        auth: auth_state.clone(),
        api: api_state.clone(),
    };
    // Forge, LLM and MCP connect forms, and LLM and MCP callbacks; the flows themselves
    // live in `factory-api`.
    let oauth_routes = Router::new()
        .ui_route("/auth/forge/github/connect", post(forge_auth::connect))
        .ui_route("/auth/forge/github/install", post(forge_auth::install))
        .ui_route("/auth/llm/{kind}/connect", post(llm_auth::connect))
        .ui_route(
            "/auth/llm/connections/{id}/relogin",
            post(llm_auth::relogin),
        )
        .ui_route("/auth/llm/{kind}/callback", get(llm_auth::callback))
        .ui_route("/auth/mcp/{id}/connect", post(mcp_auth::connect))
        .ui_route("/auth/mcp/callback", get(mcp_auth::callback))
        .with_state(browser_flows.clone());

    // Unauthenticated login/callback/LLM-connect endpoints hit Postgres and
    // outbound OAuth providers, so they get the same bounded
    // concurrency/load-shedding/timeout pool as the authenticated UI routes
    // instead of running unbounded.
    let login_routes = with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .ui_route("/ui/login", get(auth::login_page))
                    .ui_route("/ui/logout", post(auth::logout))
                    .ui_route("/auth/github/callback", get(oauth::github_callback))
                    .ui_route("/auth/device", get(oauth::device_page))
                    .ui_route(
                        "/ui/app.css",
                        css_asset(include_str!("../templates/app.css")),
                    )
                    .ui_route(
                        "/ui/favicon.svg",
                        svg_asset(include_str!("../templates/favicon.svg")),
                    )
                    .with_state(auth_state.clone())
                    .merge(oauth_routes)
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    )),
                origin_policy.clone(),
            ),
            unauthenticated_pool.clone(),
            Some(request_timeout),
        ),
        origin_policy.clone(),
    )
    .merge(device_routes)
    .merge(login_submit);

    let forge_callback = with_observability_and_security(
        with_capacity_limits(
            Router::new()
                .ui_route("/auth/forge/github/callback", get(forge_auth::callback))
                .ui_route("/auth/forge/github/setup", get(forge_auth::setup))
                .with_state(browser_flows)
                .layer(axum_mw::from_fn_with_state(
                    origin_policy.clone(),
                    origin::canonical_loopback_redirect,
                )),
            unauthenticated_pool.clone(),
            Some(request_timeout),
        ),
        origin_policy.clone(),
    );
    let login_routes = login_routes.merge(forge_callback);

    let web_state = WebState {
        api: api_state.clone(),
    };

    // SSE is exempt from the per-request timeout (streams run until the run
    // closes) but still shares bounded concurrency/load-shedding, and auth.
    // It gets its own `with_observability_layers`: merging SSE routes into
    // the already-wrapped UI router would leave them without sensitive-
    // header redaction, request-ids, and trace spans.
    let sse_routes = with_observability_layers(with_capacity_limits(
        Router::new()
            .ui_route("/ui/events", get(sse::stream_runs))
            .ui_route("/ui/workflows/events", get(sse::stream_workflows))
            .ui_route("/ui/runs/{run_id}/events", get(sse::stream_run_events))
            .ui_route("/ui/runs/{run_id}/output", get(sse::stream_run_output))
            .ui_route("/ui/runs/{run_id}/spans", get(sse::stream_run_spans))
            .ui_route("/ui/work-items/events", get(sse::stream_work_items))
            .ui_route(
                "/ui/workflows/{workflow_id}/events",
                get(sse::stream_workflow_runs),
            )
            .ui_route("/ui/schedules/events", get(sse::stream_schedules))
            .ui_route(
                "/ui/trace-destinations/events",
                get(sse::stream_trace_destinations),
            )
            .ui_route("/ui/repositories/events", get(sse::stream_repositories))
            .ui_route("/ui/llm-providers/events", get(sse::stream_llm_providers))
            .ui_route("/ui/mcp-servers/events", get(sse::stream_mcp_servers))
            .ui_route("/ui/skills/events", get(sse::stream_skills))
            .ui_route(
                "/ui/work-items/{work_item_id}/events",
                get(sse::stream_work_item),
            )
            .with_state(web_state.clone()),
        authenticated_pool.clone(),
        None,
    ));

    let web_state_skills = web_state.clone();
    let tenant_switch_route = Router::new()
        .ui_route("/ui/tenant/switch", post(auth::tenant_switch))
        .with_state(auth_state.clone());
    let ui_routes = with_observability_layers(with_capacity_limits(
        with_post_guards(
            Router::new()
                .ui_route("/ui", get(ui::index))
                .ui_route("/ui/runs", post(ui::create_run))
                .ui_route("/ui/runs/new", get(ui::run_new))
                .ui_route("/ui/work-items", get(ui::list_work_items))
                .ui_route("/ui/work-items/{work_item_id}", get(ui::work_item_detail))
                .ui_route(
                    "/ui/work-items/{work_item_id}/cancel",
                    post(ui::cancel_work_item),
                )
                .ui_route(
                    "/ui/work-items/{work_item_id}/retry",
                    post(ui::retry_work_item),
                )
                .ui_route(
                    "/ui/work-items/{work_item_id}/priority",
                    post(ui::update_work_item_priority),
                )
                .ui_route(
                    "/ui/schedules",
                    get(ui::list_schedules).post(ui::create_schedule),
                )
                .ui_route(
                    "/ui/repositories",
                    get(ui::list_repositories).post(ui::register_repositories),
                )
                .ui_route(
                    "/ui/repositories/connections/{connection_id}/disconnect",
                    post(ui::disconnect_connection),
                )
                .ui_route(
                    "/ui/repositories/{repository_id}/remove",
                    post(ui::remove_repository),
                )
                .ui_route(
                    "/ui/schedules/{schedule_id}/enabled",
                    post(ui::set_schedule_enabled),
                )
                .ui_route(
                    "/ui/schedules/{schedule_id}/update",
                    post(ui::update_schedule),
                )
                .ui_route(
                    "/ui/schedules/{schedule_id}/delete",
                    post(ui::delete_schedule),
                )
                .ui_route(
                    "/ui/trace-destinations",
                    get(ui::list_trace_destinations).post(ui::create_trace_destination),
                )
                .ui_route(
                    "/ui/trace-destinations/{destination_id}/update",
                    post(ui::update_trace_destination),
                )
                .ui_route(
                    "/ui/trace-destinations/{destination_id}/delete",
                    post(ui::delete_trace_destination),
                )
                .ui_route(
                    "/ui/trace-destinations/{destination_id}/requeue",
                    post(ui::requeue_trace_exports),
                )
                .ui_route("/ui/csrf", get(auth::csrf_endpoint))
                .ui_route(
                    "/ui/workflows",
                    get(ui::workflows).post(ui::create_workflow),
                )
                .ui_route("/ui/workflows/new", get(ui::workflow_new))
                .ui_route("/ui/workflows/validate", post(ui::workflow_validate))
                .ui_route(
                    "/ui/workflows/snapshots/{sha256}",
                    get(ui::workflow_snapshot),
                )
                .ui_route("/ui/workflows/{workflow_id}", get(ui::workflow_detail))
                .ui_route("/ui/workflows/{workflow_id}/edit", get(ui::workflow_edit))
                .ui_route(
                    "/ui/workflows/{workflow_id}/revisions",
                    post(ui::create_workflow_revision),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/delete",
                    post(ui::delete_workflow),
                )
                .ui_route("/ui/llm-providers", get(ui::list_llm_providers))
                .ui_route(
                    "/ui/mcp-servers",
                    get(ui::list_mcp_servers).post(ui::create_mcp_server),
                )
                .ui_route(
                    "/ui/mcp-servers/{id}/enabled",
                    post(ui::set_mcp_server_enabled),
                )
                .ui_route(
                    "/ui/mcp-servers/{id}/clear-oauth",
                    post(ui::clear_mcp_oauth),
                )
                .ui_route("/ui/mcp-servers/{id}/delete", post(ui::delete_mcp_server))
                .ui_route(
                    "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/bind",
                    post(ui::bind_workflow_mcp),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/unbind",
                    post(ui::unbind_workflow_mcp),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/llm-providers/{provider_id}/bind",
                    post(ui::bind_workflow_llm),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/llm-providers/{provider_id}/unbind",
                    post(ui::unbind_workflow_llm),
                )
                .ui_route(
                    "/ui/llm-providers/{id}/disconnect",
                    post(ui::disconnect_llm_provider),
                )
                .ui_route(
                    "/ui/llm-providers/{id}/enabled",
                    post(ui::set_llm_provider_enabled),
                )
                .ui_route(
                    "/ui/workflow-editor.js",
                    js_asset(concat!(
                        "(() => {\n'use strict';\n",
                        include_str!("../templates/workflow-editor/core.js"),
                        include_str!("../templates/workflow-editor/persist.js"),
                        include_str!("../templates/workflow-editor/edges.js"),
                        include_str!("../templates/workflow-editor/navigation.js"),
                        include_str!("../templates/workflow-editor/canvas.js"),
                        include_str!("../templates/workflow-editor/inspector.js"),
                        include_str!("../templates/workflow-editor/inspector-task.js"),
                        include_str!("../templates/workflow-editor/inspector-flow.js"),
                        include_str!("../templates/workflow-editor/source.js"),
                        include_str!("../templates/workflow-editor/boot.js"),
                        "})();\n",
                    )),
                )
                .ui_route(
                    "/ui/dashboard.js",
                    js_asset(include_str!("../templates/dashboard.js")),
                )
                .ui_route("/ui/runs/{run_id}/pipeline", get(ui::pipeline))
                .ui_route(
                    "/ui/runs/{run_id}/artifacts/{artifact_id}",
                    get(ui::artifact_detail),
                )
                .ui_route(
                    "/ui/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
                    get(ui::download_task_log),
                )
                .ui_route("/ui/runs/{run_id}", get(ui::run_detail))
                .ui_route("/ui/runs/{run_id}/decision", post(ui::decide_approval))
                .ui_route("/ui/runs/{run_id}/cancel", post(ui::cancel_run))
                .with_state(web_state)
                .merge(tenant_switch_route),
            origin_policy.clone(),
        ),
        authenticated_pool.clone(),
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
    ))
    .layer(axum_mw::from_fn(middleware::html_error_pages));

    // Skill routes get their own body limit (see
    // `MAX_SKILL_FORM_BODY_BYTES`): the Markdown form is percent-encoded
    // `application/x-www-form-urlencoded`, so the shared 256 KiB guard
    // would reject valid 90–128 KiB skills with 413. They are kept out of
    // `ui_routes` so the tighter limit never applies to them; the decoded
    // 128 KiB cap is enforced again by `parse_skill_markdown`.
    let skill_routes = with_observability_layers(with_capacity_limits(
        with_skill_post_guards(
            Router::new()
                .ui_route("/ui/skills", get(ui::list_skills).post(ui::create_skill))
                .ui_route("/ui/skills/new", get(ui::skill_new))
                // Raw text, so it needs none of the form route's encoding headroom.
                .ui_route(
                    "/ui/skills/parse",
                    post(ui::parse_skill_import)
                        .layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES)),
                )
                .ui_route("/ui/skills/{id}/delete", post(ui::delete_skill))
                .ui_route(
                    "/ui/skill-editor.js",
                    js_asset(include_str!("../templates/skill-editor.js")),
                )
                .with_state(web_state_skills),
            origin_policy.clone(),
        ),
        authenticated_pool.clone(),
        Some(request_timeout),
    ))
    .route_layer(axum_mw::from_fn_with_state(
        auth_state,
        auth::require_ui_auth,
    ))
    // Outermost, like the UI routes: the 401 sign-in page carries the
    // security headers instead of bypassing them.
    .route_layer(axum_mw::from_fn_with_state(
        origin_policy.clone(),
        security_headers_middleware,
    ))
    .layer(axum_mw::from_fn(middleware::html_error_pages));

    let misc_routes = Router::new().ui_route("/", get(|| async { Redirect::to("/ui") }));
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
mod tests;
