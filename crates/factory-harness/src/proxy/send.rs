//! Upstream send for provider routes: estimate pre-charge and the
//! cancellable send (extracted from `server` to keep it under the
//! module size limit).
use axum::body::Body;
use axum::http::{Response, StatusCode};

use super::billing::RequestEstimate;
use super::grant::Grant;
use super::provider::Provider;
use super::response::estimate_charge_micros;
use super::server::error_response;
use super::usage::EstimateChargeGuard;

/// Sends the upstream request. In-flight cancellation: dropping the
/// `TokenGuard` (task end, cancel, or deadline) aborts the send
/// immediately; the pre-charged estimate stands in that case, since
/// the provider may already have billed. A failed connect certainly
/// never reached the provider, so the estimate is refunded; any other
/// send failure (e.g. a timeout) may have been billed, so it stands.
pub(super) async fn send_upstream(
    grant: &Grant,
    provider: Provider,
    request: reqwest::RequestBuilder,
    estimate_guard: &mut Option<EstimateChargeGuard>,
) -> Result<reqwest::Response, Response<Body>> {
    let send_fut = request.send();
    tokio::select! {
        () = grant.usage.cancel.cancelled() => Err(error_response(
            StatusCode::from_u16(499).unwrap_or(StatusCode::BAD_GATEWAY),
            "request cancelled",
        )),
        sent = send_fut => match sent {
            Ok(response) => Ok(response),
            Err(err) => {
                if err.is_connect()
                    && let Some(guard) = estimate_guard.as_mut()
                {
                    guard.refund();
                }
                // Sanitized: never echo upstream URLs/headers (which could
                // carry credentials or internal endpoints) to the sandbox.
                tracing::warn!(
                    provider = provider.segment(),
                    task = %grant.task_label,
                    is_timeout = err.is_timeout(),
                    is_connect = err.is_connect(),
                    "credential proxy upstream request failed"
                );
                Err(error_response(StatusCode::BAD_GATEWAY, "upstream request failed"))
            }
        },
    }
}

/// Charges the request estimate up front (see the call site in
/// `server`): returns the guard that owns the pre-charge until the
/// pump replaces it with the real usage or an early refund applies.
pub(super) fn pre_charge_estimate(
    grant: &Grant,
    provider: Provider,
    request_model: Option<&str>,
    estimate: Option<RequestEstimate>,
) -> Option<EstimateChargeGuard> {
    estimate.and_then(|estimate| {
        EstimateChargeGuard::charge(
            &grant.usage,
            provider,
            estimate_charge_micros(provider, request_model, estimate, 0),
        )
    })
}
