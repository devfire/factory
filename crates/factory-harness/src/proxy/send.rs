//! Upstream send for provider routes: estimate pre-charge and the
//! cancellable send (extracted from `server` to keep it under the
//! module size limit).
use axum::body::Body;
use axum::http::{Response, StatusCode};

use super::billing::RequestEstimate;
use super::grant::Grant;
use super::pricing::PricingTable;
use super::provider::Provider;
use super::response::estimate_charge_micros;
use super::server::error_response;
use super::trace::{LlmRecord, PendingCall};
use super::usage::EstimateChargeGuard;
use factory_core::trace::SpanStatus;

/// Sends the upstream request. In-flight cancellation: dropping the
/// `TokenGuard` (task end, cancel, or deadline) aborts the send
/// immediately; the pre-charged estimate stands in that case, since
/// the provider may already have billed. A failed connect certainly
/// never reached the provider, so the estimate is refunded; any other
/// send failure (e.g. a timeout) may have been billed, so it stands.
async fn send_upstream(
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

/// Records a send that got no response.
fn record_send_failure(
    grant: &Grant,
    mut pending: PendingCall,
    estimate_guard: Option<&EstimateChargeGuard>,
) {
    // A refunded estimate (failed connect) leaves nothing charged.
    pending.standing_micros = estimate_guard.map_or(0, EstimateChargeGuard::standing_micros);
    if grant.usage.cancel.is_cancelled() {
        pending.fail(SpanStatus::Cancelled, "request cancelled");
    } else {
        pending.fail(SpanStatus::Error, "upstream request failed");
    }
}

/// Charges the request estimate up front (see the call site in
/// `server`): returns the guard that owns the pre-charge until the
/// pump replaces it with the real usage or an early refund applies.
fn pre_charge_estimate(
    pricing: &PricingTable,
    grant: &Grant,
    provider: Provider,
    request_model: Option<&str>,
    estimate: Option<RequestEstimate>,
) -> Option<EstimateChargeGuard> {
    estimate.and_then(|estimate| {
        EstimateChargeGuard::charge(
            &grant.usage,
            provider,
            estimate_charge_micros(pricing, provider, request_model, estimate, 0),
        )
    })
}

/// A response, the estimate still charged for it and its trace record.
pub(super) type Sent = (
    reqwest::Response,
    Option<EstimateChargeGuard>,
    Option<LlmRecord>,
);

/// Charges the estimate as the request is handed to the HTTP client: once
/// sent, the provider may bill even if this ends before headers (disconnect,
/// revocation, timeout). The pump replaces it with the real usage; it is
/// refunded only on a failed connect or an error status. A request that gets
/// no response is recorded here.
pub(super) async fn send_traced(
    pricing: &PricingTable,
    grant: &Grant,
    provider: Provider,
    model: Option<&str>,
    estimate: Option<RequestEstimate>,
    request: reqwest::RequestBuilder,
) -> Result<Sent, Response<Body>> {
    let record = estimate.map(|_| LlmRecord::new(provider, model.map(str::to_owned)));
    let mut pending = PendingCall::new(&grant.usage, record);
    let mut estimate_guard = pre_charge_estimate(pricing, grant, provider, model, estimate);
    pending.standing_micros = estimate_guard
        .as_ref()
        .map_or(0, EstimateChargeGuard::standing_micros);
    match send_upstream(grant, provider, request, &mut estimate_guard).await {
        Ok(upstream) => Ok((upstream, estimate_guard, pending.into_record())),
        Err(err_resp) => {
            record_send_failure(grant, pending, estimate_guard.as_ref());
            Err(err_resp)
        }
    }
}
