pub mod auth;
pub mod auth_service;
pub mod client;
pub mod client_auth;
mod client_health;
mod client_identity;
pub mod client_intake;
mod client_llm;
mod client_logs;
mod client_mcp;
mod client_repositories;
mod client_resource_streams;
mod client_schedules;
mod client_skills;
mod client_stream;
mod client_trace_destinations;
pub mod client_traces;
mod client_workflows;
mod device_auth;
pub mod dto;
pub mod error;
pub mod forge_connect;
pub mod github;
pub mod handlers;
mod intake_routes;
pub mod llm_connect;
pub mod llm_openrouter;
mod local_auth_routes;
pub mod mcp_connect;
pub mod mcp_engine;
pub mod mcp_oauth_client;
pub mod middleware;
pub mod openapi;
pub mod origin;
pub mod pkce;
pub mod services;
mod state;
mod webhook_routes;
pub mod webhook_verify;

pub use state::{ApiState, ApiStateDeps, BrowserLogin};

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::header;
use axum::middleware as axum_mw;
use axum::response::{IntoResponse, Response};
use factory_core::error::StoreError;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::TraceLayer;
use tracing::{error, info};
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::require_bearer_auth;
use crate::error::ApiError;
use crate::handlers::{
    approvals, artifacts, auth as auth_handlers, health, identity, identity_admin, llm_providers,
    repositories, runs, skills, task_logs, workflow_revisions, workflows,
};
use crate::middleware::{
    LOGIN_ATTEMPTS_PER_MINUTE, LoginRateLimiter, MAX_JSON_BODY_BYTES, handle_tower_error,
    make_http_span, request_id_middleware,
};
pub use crate::openapi::ApiDoc;
use crate::openapi::document_shared_responses;

/// Storage readiness probe abstraction so `factory-api` remains decoupled from `sqlx`.
#[async_trait]
pub trait ReadinessCheck: Send + Sync + 'static {
    async fn check_ready(&self) -> Result<(), StoreError>;
}

/// An IPv4/IPv6 CIDR range (e.g. `10.0.0.0/8`, `2001:db8::/32`, or a bare
/// address meaning a single host). Used to decide whether the TCP peer of a
/// request is a trusted reverse proxy whose `X-Forwarded-For` may be believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    /// The range, with host bits already masked off.
    net: ipnet::IpNet,
}

impl IpCidr {
    /// Parses `"10.0.0.0/8"`-style notation; a bare address is a /32 or /128
    /// host route. Host bits in the address are masked off.
    ///
    /// # Errors
    ///
    /// Returns [`IpCidrParseError`] for a malformed address or prefix length.
    pub fn parse(value: &str) -> Result<Self, IpCidrParseError> {
        let (addr, prefix) = match value.split_once('/') {
            Some((addr, prefix)) => {
                let prefix_len: u8 = prefix
                    .trim()
                    .parse()
                    .map_err(|_| IpCidrParseError(value.to_owned()))?;
                (addr.trim(), Some(prefix_len))
            }
            None => (value.trim(), None),
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| IpCidrParseError(value.to_owned()))?;
        let ip = normalize_ip(ip);
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = prefix.unwrap_or(max_prefix);
        if prefix_len > max_prefix {
            return Err(IpCidrParseError(value.to_owned()));
        }
        let net =
            ipnet::IpNet::new(ip, prefix_len).map_err(|_| IpCidrParseError(value.to_owned()))?;
        // Store the truncated network so equality matches the masked
        // representation the hand-written parser produced.
        let net = ipnet::IpNet::new(net.network(), prefix_len)
            .map_err(|_| IpCidrParseError(value.to_owned()))?;
        Ok(Self { net })
    }

    /// Whether `ip` falls in this range. IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`) are compared as their IPv4 form so a proxy reached
    /// over a dual-stack socket still matches an IPv4 CIDR.
    #[must_use]
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.net.contains(&normalize_ip(*ip))
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Error returned by [`IpCidr::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCidrParseError(String);

impl fmt::Display for IpCidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CIDR: {:?}", self.0)
    }
}

impl std::error::Error for IpCidrParseError {}

/// Server configuration for `factory-api`.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Whether `repo_url` may reference local paths / `file://` (default: `false`).
    pub allow_local_repos: bool,
    /// Global maximum concurrent in-flight HTTP requests before load-shedding with `503`.
    pub max_concurrency: usize,
    /// Per-request handler timeout before returning `504 Gateway Timeout`.
    pub request_timeout: Duration,
    /// Maximum time to wait for in-flight requests to finish during shutdown before truncating.
    pub drain_timeout: Duration,
    /// CIDRs of reverse proxies whose `X-Forwarded-For` header is trusted for
    /// client-IP resolution (e.g. login rate limiting). Empty (default):
    /// never trust the header — the TCP peer address is the client, so a
    /// client cannot spoof its identity by sending the header itself.
    /// Only set this when the server is reachable exclusively through those
    /// proxies. The same CIDRs gate every other forwarding header
    /// (`X-Forwarded-Host`, `X-Forwarded-Proto`, RFC 7239 `Forwarded`):
    /// they are honored only when the TCP peer is inside one of these CIDRs.
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    /// Canonical public origin (`scheme://host[:port]`, no path/query) of this
    /// deployment, when served behind a proxy or under a public name. When set,
    /// it is the sole source of the effective authority and scheme used for
    /// OAuth callback URLs, cookie `Secure`, CSP loopback widening, and
    /// same-origin checks — client-supplied forwarding headers can never move
    /// them. `None` (default): derive from `Host` (plus forwarding headers
    /// from trusted proxies only, see [`Self::trusted_proxy_cidrs`]).
    pub public_base_url: Option<url::Url>,
    /// Local username/password login is enabled (no GitHub required).
    pub local_login_enabled: bool,
    /// Normalized username of the local account that manages local accounts
    /// (`--local-username`); `None`: nobody can over HTTP.
    pub local_operator: Option<String>,
    /// Attempt budget of the password routes and the browser sign-in; clones
    /// share it. Use [`Self::login_rate_limiter`].
    pub login_limiter: LoginRateLimiter,
    /// Shared HMAC-SHA256 secret verifying inbound GitHub App webhooks
    /// (`FACTORY_GITHUB_APP_WEBHOOK_SECRET`). Lives strictly on `serve`, never
    /// on workers. `None` causes `/webhooks/github` to fail closed with `401`.
    pub github_webhook_secret: Option<secrecy::SecretString>,
    /// The `iss` of trace export tokens (`FACTORY_OIDC_ISSUER`, defaulting to
    /// the public base URL). `None`: destinations cannot be created.
    pub oidc_issuer: Option<String>,
}

impl ApiConfig {
    /// The shared attempt budget, honoring the trusted proxies.
    #[must_use]
    pub fn login_rate_limiter(&self) -> LoginRateLimiter {
        self.login_limiter
            .clone()
            .trusting(self.trusted_proxy_cidrs.clone())
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            allow_local_repos: false,
            max_concurrency: 128,
            request_timeout: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(15),
            trusted_proxy_cidrs: Vec::new(),
            public_base_url: None,
            local_login_enabled: false,
            local_operator: None,
            login_limiter: LoginRateLimiter::new(LOGIN_ATTEMPTS_PER_MINUTE, Vec::new()),
            github_webhook_secret: None,
            oidc_issuer: None,
        }
    }
}

/// Errors returned by [`build_router`] and [`build_router_and_openapi`].
#[derive(Debug, Error)]
pub enum RouterBuildError {
    #[error("OpenAPI YAML serialization failed: {0}")]
    Yaml(#[from] serde_saphyr::SerializeError),
    #[error("OpenAPI JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

/// Errors returned by [`serve_with_graceful_shutdown`].
#[derive(Debug, Error)]
pub enum ServeError {
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("graceful shutdown drain exceeded {timeout:?}; remaining connections were truncated")]
    DrainTimeout { timeout: Duration },
}

/// Builds the Axum router and the generated `OpenAPI` 3.1.0 specification atomically via `utoipa-axum`.
///
/// # Errors
///
/// Returns [`RouterBuildError`] when the `OpenAPI` document fails to
/// serialize, so the server does not start with a broken specification.
#[allow(clippy::too_many_lines)] // One flat route table.
pub fn build_router_and_openapi(
    state: ApiState,
) -> Result<(Router, utoipa::openapi::OpenApi), RouterBuildError> {
    let auth_state = state.clone();

    let (v1_router, mut openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(runs::create_run, runs::list_runs))
        .routes(routes!(repositories::authorize_forge_connection))
        .routes(routes!(repositories::list_forge_connections))
        .routes(routes!(repositories::delete_forge_connection))
        .routes(routes!(
            repositories::create_repository,
            repositories::list_repositories
        ))
        .routes(routes!(repositories::list_available_repositories))
        .routes(routes!(repositories::create_repositories_bulk))
        .routes(routes!(
            repositories::get_repository,
            repositories::update_repository,
            repositories::delete_repository
        ))
        .routes(routes!(repositories::resolve_repository_ref))
        .routes(routes!(runs::get_run_detail))
        .routes(routes!(runs::cancel_run))
        .routes(routes!(runs::list_events))
        .routes(routes!(runs::stream_events))
        .routes(routes!(runs::stream_output))
        .routes(routes!(handlers::traces::get_run_trace))
        .routes(routes!(handlers::traces::list_run_spans))
        .routes(routes!(handlers::traces::stream_run_spans))
        .routes(routes!(
            handlers::traces::get_trace_settings,
            handlers::traces::put_trace_settings
        ))
        .routes(routes!(handlers::streams::stream_runs))
        .routes(routes!(handlers::resource_streams::stream_workflows))
        .routes(routes!(handlers::resource_streams::stream_workflow))
        .routes(routes!(handlers::resource_streams::stream_repositories))
        .routes(routes!(
            handlers::resource_streams::stream_forge_connections
        ))
        .routes(routes!(handlers::resource_streams::stream_llm_providers))
        .routes(routes!(handlers::resource_streams::stream_mcp_servers))
        .routes(routes!(handlers::resource_streams::stream_skills))
        .routes(routes!(
            handlers::trace_destinations::list_trace_destinations,
            handlers::trace_destinations::create_trace_destination
        ))
        .routes(routes!(
            handlers::trace_destinations::stream_trace_destinations
        ))
        .routes(routes!(
            handlers::trace_destinations::get_trace_destination,
            handlers::trace_destinations::update_trace_destination,
            handlers::trace_destinations::delete_trace_destination
        ))
        .routes(routes!(handlers::trace_destinations::requeue_trace_exports))
        .routes(routes!(workflows::convert_workflow))
        .routes(routes!(workflows::get_workflow_snapshot))
        .routes(routes!(skills::parse_skill))
        .routes(routes!(approvals::get_plan))
        .routes(routes!(approvals::decide_approval))
        .routes(routes!(artifacts::list_artifacts))
        .routes(routes!(artifacts::download_artifact))
        .routes(routes!(task_logs::list_task_logs))
        .routes(routes!(task_logs::download_task_log))
        .routes(routes!(workflows::validate_workflow))
        .routes(routes!(
            workflows::create_workflow,
            workflows::list_workflows
        ))
        .routes(routes!(
            workflows::get_workflow,
            workflows::update_workflow,
            workflows::delete_workflow
        ))
        .routes(routes!(
            workflow_revisions::list_workflow_revisions,
            workflow_revisions::create_workflow_revision
        ))
        .routes(routes!(identity::me))
        .routes(routes!(identity::revoke_user_sessions))
        .routes(routes!(identity::list_membership_audit))
        .routes(routes!(
            identity_admin::list_members,
            identity_admin::add_member
        ))
        .routes(routes!(
            identity_admin::update_member,
            identity_admin::remove_member
        ))
        .routes(routes!(
            identity_admin::list_local_users,
            identity_admin::create_local_user
        ))
        .routes(routes!(identity_admin::reset_local_password))
        .routes(routes!(identity_admin::disable_local_user))
        .routes(routes!(identity_admin::enable_local_user))
        .routes(routes!(skills::list_skills, skills::create_skill))
        .routes(routes!(
            skills::get_skill,
            skills::patch_skill,
            skills::delete_skill
        ))
        .routes(routes!(handlers::llm_enroll::enroll_llm_provider))
        .routes(routes!(handlers::llm_enroll::authorize_llm_provider))
        .routes(routes!(handlers::llm_enroll::relogin_llm_provider))
        .routes(routes!(handlers::mcp_oauth::authorize_mcp_oauth))
        .routes(routes!(llm_providers::list_llm_providers))
        .routes(routes!(llm_providers::get_llm_provider))
        .routes(routes!(
            llm_providers::patch_llm_provider,
            llm_providers::delete_llm_provider
        ))
        .routes(routes!(
            llm_providers::list_workflow_llm_bindings,
            llm_providers::replace_workflow_llm_bindings
        ))
        .routes(routes!(
            llm_providers::bind_workflow_llm_provider,
            llm_providers::unbind_workflow_llm_provider
        ))
        .routes(routes!(
            handlers::mcp_servers::list_mcp_servers,
            handlers::mcp_servers::create_mcp_server
        ))
        .routes(routes!(
            handlers::mcp_servers::get_mcp_server,
            handlers::mcp_servers::patch_mcp_server,
            handlers::mcp_servers::delete_mcp_server
        ))
        .routes(routes!(handlers::mcp_servers::clear_mcp_oauth))
        .routes(routes!(
            handlers::mcp_servers::list_workflow_mcp_bindings,
            handlers::mcp_servers::replace_workflow_mcp_bindings
        ))
        .routes(routes!(
            handlers::mcp_servers::bind_workflow_mcp_server,
            handlers::mcp_servers::unbind_workflow_mcp_server
        ))
        .routes(routes!(workflow_revisions::get_workflow_revision))
        .routes(routes!(auth_handlers::logout))
        .routes(routes!(auth_handlers::switch_tenant))
        .routes(routes!(auth_handlers::list_tenants))
        .split_for_parts();
    let (password_router, password_openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(identity_admin::change_password))
        .split_for_parts();
    let (intake_router, intake_openapi) = intake_routes::router();
    let v1_router = v1_router
        .merge(intake_router)
        .merge(local_auth_routes::rate_limited(&state, password_router));
    let (local_token_router, local_token_openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(identity_admin::local_token))
        .split_for_parts();
    // Two routers: issuance and polling have different limits.
    let (code_router, code_openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(auth_handlers::device_code))
        .split_for_parts();
    let (token_router, token_openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(auth_handlers::device_token))
        .split_for_parts();
    let (health_router, health_openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(health::healthz))
        .routes(routes!(health::readyz))
        .routes(routes!(health::openapi_yaml))
        .routes(routes!(health::openapi_json))
        .split_for_parts();
    let (webhook_router, webhook_openapi) = webhook_routes::router(&state).split_for_parts();
    openapi.merge(health_openapi);
    openapi.merge(code_openapi);
    openapi.merge(token_openapi);
    openapi.merge(password_openapi);
    openapi.merge(intake_openapi);
    openapi.merge(local_token_openapi);
    openapi.merge(webhook_openapi);
    let (well_known_router, well_known_openapi) = handlers::well_known::router(&state);
    openapi.merge(well_known_openapi);
    document_shared_responses(&mut openapi);

    openapi.openapi = utoipa::openapi::OpenApiVersion::Version31;

    let device_router = device_auth::router(&state, code_router, token_router)
        .merge(local_auth_routes::token_router(&state, local_token_router));
    let webhook_router = webhook_router.with_state(state.clone());
    let webhook_router = webhook_router.merge(well_known_router);
    let router = assemble_router(
        state,
        auth_state,
        v1_router,
        health_router,
        device_router,
        webhook_router,
        &openapi,
    )?;
    Ok((router, openapi))
}

/// Applies auth, load-shedding, and shared outer layers to the split routers.
fn assemble_router(
    state: ApiState,
    auth_state: ApiState,
    v1_router: Router<ApiState>,
    health_router: Router<ApiState>,
    device_router: Router,
    webhook_router: Router,
    openapi: &utoipa::openapi::OpenApi,
) -> Result<Router, RouterBuildError> {
    let max_concurrency = state.config.max_concurrency.max(1);
    let request_timeout = state.config.request_timeout;

    let v1_protected = v1_router
        .with_state(state.clone())
        .method_not_allowed_fallback(method_not_allowed)
        .route_layer(axum_mw::from_fn_with_state(auth_state, require_bearer_auth));

    let spec_yaml = Arc::new(serde_saphyr::to_string(openapi)?);
    let spec_json = Arc::new(serde_json::to_string_pretty(openapi)?);

    // Health probes stay outside the shared load-shed/concurrency/timeout pool:
    // an unauthenticated flood (or a slow /readyz DB ping) must not shed
    // authenticated API traffic or the liveness/readiness probes themselves.
    // Both routers share the outer tracing, sensitive-header redaction, and
    // request-ID layers once after merging.
    let health_router = health_router
        .with_state(state)
        .layer(axum::Extension(health::OpenApiYaml(spec_yaml)))
        .layer(axum::Extension(health::OpenApiJson(spec_json)));

    #[expect(
        clippy::disallowed_methods,
        reason = "problem-details 404 fallback for unmatched API paths"
    )]
    let api_router = v1_protected.fallback(route_not_found).layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(handle_tower_error))
            .layer(LoadShedLayer::new())
            .layer(GlobalConcurrencyLimitLayer::with_semaphore(Arc::new(
                Semaphore::new(max_concurrency),
            )))
            .layer(TimeoutLayer::new(request_timeout))
            // Enforced while `ApiJson` reads the body, so an oversize request is answered with
            // problem details; `RequestBodyLimitLayer` would answer in plain text itself.
            .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES)),
    );

    Ok(api_router
        .merge(health_router)
        .merge(device_router)
        .merge(webhook_router)
        .layer(TraceLayer::new_for_http().make_span_with(make_http_span))
        .layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
        .layer(axum_mw::from_fn(request_id_middleware)))
}

/// Fallback for unmatched routes: a bare Axum 404 names neither the route
/// attempted nor the request, so render the same problem-details body as
/// handler errors with both.
async fn method_not_allowed(req: Request) -> Response {
    ApiError::method_not_allowed(format!(
        "method {} is not allowed on {}; check the allowed methods in the Allow header",
        req.method(),
        req.uri().path()
    ))
    .into_response()
}

async fn route_not_found(req: Request) -> Response {
    ApiError::not_found(format!(
        "no Factory route matches {} {}; check the request path and any base-URL path prefix",
        req.method(),
        req.uri().path()
    ))
    .into_response()
}

/// Builds the Axum router without returning the `OpenAPI` struct.
///
/// # Errors
///
/// Returns [`RouterBuildError`] when the `OpenAPI` document fails to
/// serialize, so the server does not start with a broken specification.
pub fn build_router(state: ApiState) -> Result<Router, RouterBuildError> {
    build_router_and_openapi(state).map(|(router, _)| router)
}

/// Runs the Axum HTTP server until `cancel` triggers, then flips `/readyz` to `503` and waits up to
/// `drain_timeout` for in-flight requests to finish.
///
/// If `drain_timeout` expires before in-flight requests finish, the server future is dropped—truncating
/// remaining connections—and [`ServeError::DrainTimeout`] is returned so the process exits non-zero.
///
/// # Errors
///
/// Returns [`ServeError::Io`] if the HTTP server fails with an I/O error, or
/// [`ServeError::DrainTimeout`] if in-flight requests do not finish within `drain_timeout`
/// after cancellation is triggered.
pub async fn serve_with_graceful_shutdown(
    listener: TcpListener,
    router: Router,
    draining: Arc<AtomicBool>,
    drain_timeout: Duration,
    cancel: CancellationToken,
) -> Result<(), ServeError> {
    let shutdown_draining = Arc::clone(&draining);
    let shutdown_cancel = cancel.clone();

    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_cancel.cancelled().await;
        shutdown_draining.store(true, Ordering::Release);
        info!("shutdown signal received; readiness flipped to 503, draining in-flight requests");
    });

    let mut server_fut = Box::pin(std::future::IntoFuture::into_future(server));

    tokio::select! {
        res = &mut server_fut => {
            res.map_err(ServeError::Io)
        }
        () = cancel.cancelled() => {
            draining.store(true, Ordering::Release);
            match tokio::time::timeout(drain_timeout, server_fut).await {
                Ok(Ok(())) => {
                    info!("HTTP server drained cleanly");
                    Ok(())
                }
                Ok(Err(err)) => Err(ServeError::Io(err)),
                Err(_) => {
                    error!(
                        drain_timeout_ms = drain_timeout.as_millis(),
                        "HTTP server drain deadline expired; truncating remaining in-flight connections"
                    );
                    Err(ServeError::DrainTimeout {
                        timeout: drain_timeout,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_cidr_contains_ipv4_and_ipv6() {
        let v4 = IpCidr::parse("10.0.0.0/8").unwrap();
        assert!(v4.contains(&"10.1.2.3".parse().unwrap()));
        assert!(!v4.contains(&"11.0.0.1".parse().unwrap()));
        assert!(!v4.contains(&"2001:db8::1".parse().unwrap()));

        let v6 = IpCidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(&"2001:db8:abcd::1".parse().unwrap()));
        assert!(!v6.contains(&"2001:db9::1".parse().unwrap()));

        // Bare address is a host route; host bits are masked off.
        assert!(
            IpCidr::parse("192.168.1.1")
                .unwrap()
                .contains(&"192.168.1.1".parse().unwrap())
        );
        assert!(
            !IpCidr::parse("192.168.1.1")
                .unwrap()
                .contains(&"192.168.1.2".parse().unwrap())
        );
        assert!(
            IpCidr::parse("10.1.2.3/8")
                .unwrap()
                .contains(&"10.9.9.9".parse().unwrap())
        );
        // /0 matches any address of the same family.
        assert!(
            IpCidr::parse("0.0.0.0/0")
                .unwrap()
                .contains(&"203.0.113.1".parse().unwrap())
        );
        // IPv4-mapped IPv6 compares as IPv4.
        assert!(v4.contains(&"::ffff:10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn ip_cidr_rejects_malformed_input() {
        assert!(IpCidr::parse("10.0.0.0/33").is_err());
        assert!(IpCidr::parse("2001:db8::/129").is_err());
        assert!(IpCidr::parse("not-an-ip").is_err());
        assert!(IpCidr::parse("10.0.0.0/-1").is_err());
        assert!(IpCidr::parse("").is_err());
    }
}
