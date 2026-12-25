//! Transport guards of the unauthenticated `/auth/device/*` routes. Each gets
//! its own capacity pool, so an anonymous flood cannot shed `/v1/*` traffic,
//! and every refusal keeps the RFC 8628 error shape.

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self as axum_mw, Next};
use axum::response::Response;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use tower::{BoxError, ServiceBuilder};

use crate::ApiState;
use crate::dto::DeviceErrorCode;
use crate::handlers::auth::device_error;
use crate::middleware::{LoginRateLimiter, MAX_JSON_BODY_BYTES, handle_tower_error};
use crate::origin::{OriginPolicy, admits_post, peer_ip};

/// Code issuances per minute and client address.
const CODE_REQUESTS_PER_MINUTE: u32 = 5;
const CODE_CONCURRENCY: usize = 4;
const CODE_TIMEOUT: Duration = Duration::from_secs(5);

/// Assembles the two device routes. Polling is deliberately not limited per
/// address: clients behind one NAT share it, and each code throttles itself.
pub(crate) fn router(
    state: &ApiState,
    code_router: Router<ApiState>,
    token_router: Router<ApiState>,
) -> Router {
    let policy = OriginPolicy::new(
        state.config.trusted_proxy_cidrs.clone(),
        state.config.public_base_url.clone(),
    );
    let limiter = LoginRateLimiter::new(
        CODE_REQUESTS_PER_MINUTE,
        state.config.trusted_proxy_cidrs.clone(),
    );
    let code = guarded(code_router, CODE_CONCURRENCY, CODE_TIMEOUT)
        .route_layer(axum_mw::from_fn_with_state(limiter, limit_code_requests));
    let token = guarded(
        token_router,
        state.config.max_concurrency.max(1),
        state.config.request_timeout,
    );
    code.merge(token)
        .route_layer(axum_mw::from_fn_with_state(
            policy.clone(),
            reject_cross_origin,
        ))
        .route_layer(axum_mw::from_fn_with_state(policy, response_headers))
        .with_state(state.clone())
}

fn guarded(
    router: Router<ApiState>,
    max_concurrency: usize,
    timeout: Duration,
) -> Router<ApiState> {
    router
        .route_layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(overloaded))
                .layer(LoadShedLayer::new())
                .layer(GlobalConcurrencyLimitLayer::with_semaphore(Arc::new(
                    Semaphore::new(max_concurrency),
                )))
                .layer(TimeoutLayer::new(timeout)),
        )
}

/// No client of these routes is a browser page on another origin; refusing one
/// stops it spending a visitor's address budget on unwanted codes.
async fn reject_cross_origin(
    State(policy): State<OriginPolicy>,
    mut req: Request,
    next: Next,
) -> Response {
    if !admits_post(&policy, &mut req) {
        return device_error(
            StatusCode::FORBIDDEN,
            DeviceErrorCode::InvalidRequest,
            Some("cross-origin request rejected"),
            None,
        );
    }
    next.run(req).await
}

async fn limit_code_requests(
    State(limiter): State<LoginRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    if limiter.admits(&req) {
        return next.run(req).await;
    }
    let mut res = device_error(
        StatusCode::TOO_MANY_REQUESTS,
        DeviceErrorCode::SlowDown,
        Some("too many device code requests; retry later"),
        None,
    );
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res
}

async fn overloaded(err: BoxError) -> Response {
    let error = handle_tower_error(err).await;
    let mut res = device_error(
        error.status,
        DeviceErrorCode::TemporarilyUnavailable,
        Some(&error.detail),
        None,
    );
    if let Some(secs) = error.retry_after_secs {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    res
}

/// These responses carry credentials (RFC 6749 §5.1 requires `no-store`).
pub(crate) async fn response_headers(
    State(policy): State<OriginPolicy>,
    req: Request,
    next: Next,
) -> Response {
    let is_https = policy.request_is_https(req.headers(), peer_ip(&req));
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    let fixed: [(HeaderName, &'static str); 4] = [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}
