pub mod auth;
mod forge_auth;
pub mod llm_auth;
pub mod mcp_auth;
mod mcp_engine;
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

/// Router exposing only `GET /metrics`. It is unauthenticated: serve it on a
/// private listener, never merged into the application router.
pub fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .with_state(handle)
}

/// Mounts the embedded Web UI, SSE event stream, `/health/live`, `/health/ready`,
/// and low-cardinality RED metrics middleware onto `api_router`.
#[allow(clippy::too_many_lines)]
pub fn mount_web_and_metrics(
    api_router: Router,
    api_state: ApiState,
    event_bus: Arc<dyn EventBus>,
    cancel: CancellationToken,
) -> Router {
    mount_web_and_metrics_with_mcp_oauth(api_router, api_state, event_bus, cancel, None)
}

/// Like [`mount_web_and_metrics`], but with [`mcp_auth::McpOAuth`] wired so
/// the `/auth/mcp/*` browser connect/callback routes are live instead of
/// refusing with 503. Composition roots holding a store that implements both
/// MCP ports (e.g. `PgStore`) must use this variant.
#[allow(clippy::too_many_lines)]
pub fn mount_web_and_metrics_with_mcp_oauth(
    api_router: Router,
    api_state: ApiState,
    event_bus: Arc<dyn EventBus>,
    cancel: CancellationToken,
    mcp_oauth: Option<mcp_auth::McpOAuth>,
) -> Router {
    let (mcp_oauth_flow_store, mcp_oauth_engine, mcp_operator_clients) = match mcp_oauth {
        Some(mcp_auth::McpOAuth {
            flow_store,
            engine,
            operator_clients,
        }) => (Some(flow_store), Some(engine), operator_clients),
        None => (None, None, Arc::default()),
    };
    let auth_state = auth::AuthState {
        identity_store: Arc::clone(&api_state.identity_store),
        identity_provider: Arc::clone(&api_state.identity_provider),
        allowlist: Arc::clone(&api_state.allowlist),
        clock: Arc::clone(&api_state.clock),
        llm_provider_store: Some(Arc::clone(&api_state.llm_provider_store)),
        llm_enrollments: Arc::clone(&api_state.llm_enrollments),
        mcp_admin_store: Some(Arc::clone(&api_state.mcp_store)),
        mcp_oauth_flow_store,
        mcp_operator_clients,
        mcp_oauth_engine,
        local_login_enabled: api_state.config.local_login_enabled,
        github_login_enabled: api_state.config.github_login_enabled,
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
                    .route("/ui/login/local", post(auth::local_login))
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

    let forge_callback = with_observability_and_security(
        with_capacity_limits(
            Router::new()
                .route("/auth/forge/github/callback", get(forge_auth::callback))
                .with_state(forge_auth::ForgeCallbackState {
                    auth: auth_state.clone(),
                    api: api_state.clone(),
                })
                .layer(axum_mw::from_fn_with_state(
                    origin_policy.clone(),
                    origin::canonical_loopback_redirect,
                )),
            max_concurrency,
            Some(request_timeout),
        ),
        origin_policy.clone(),
    );
    let login_routes = login_routes.merge(forge_callback);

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

    let misc_routes = Router::new()
        .route("/", get(|| async { Redirect::to("/ui") }))
        .route("/health/live", get(health::healthz))
        .route("/health/ready", get(health::readyz).with_state(api_state));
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
