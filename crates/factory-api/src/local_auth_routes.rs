//! Guards of the password-checking routes. All of them spend from one per-client
//! attempt budget, shared with the browser sign-in form.

use std::time::Duration;

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self as axum_mw, Next};
use axum::response::{IntoResponse, Response};
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

use crate::ApiState;
use crate::error::ApiError;
use crate::middleware::{LoginRateLimiter, MAX_JSON_BODY_BYTES, handle_tower_error};
use crate::origin::{OriginPolicy, admits_post};

/// The token route is unauthenticated and hashes a password, so it gets its
/// own small pool: a flood cannot shed `/v1/*` traffic.
const TOKEN_CONCURRENCY: usize = 4;
const TOKEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Guards `POST /auth/local/token`.
pub(crate) fn token_router(state: &ApiState, router: Router<ApiState>) -> Router {
    let policy = state.origin_policy();
    rate_limited(state, router)
        .route_layer(axum_mw::from_fn_with_state(
            policy.clone(),
            reject_cross_origin,
        ))
        .route_layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .route_layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_tower_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(TOKEN_CONCURRENCY))
                .layer(TimeoutLayer::new(TOKEN_TIMEOUT)),
        )
        .route_layer(axum_mw::from_fn_with_state(
            policy,
            crate::device_auth::response_headers,
        ))
        .with_state(state.clone())
}

/// Applies the login attempt budget to every route of `router`.
pub(crate) fn rate_limited(state: &ApiState, router: Router<ApiState>) -> Router<ApiState> {
    router.route_layer(axum_mw::from_fn_with_state(
        state.config.login_rate_limiter(),
        limit_attempts,
    ))
}

async fn limit_attempts(
    State(limiter): State<LoginRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    if limiter.admits(&req) {
        return next.run(req).await;
    }
    ApiError::too_many_requests("too many password attempts; retry later")
        .with_retry_after(60)
        .into_response()
}

async fn reject_cross_origin(
    State(policy): State<OriginPolicy>,
    mut req: Request,
    next: Next,
) -> Response {
    if !admits_post(&policy, &mut req) {
        return ApiError::forbidden("cross-origin request rejected").into_response();
    }
    next.run(req).await
}
