//! Estimate pricing, unreported-usage charging, and task cost reconciliation.

use factory_core::model::CostUsd;
use std::sync::atomic::Ordering;

use super::super::billing::RequestEstimate;
use super::super::pricing::{FALLBACK_PRICING, PricingTable, price_usage_micros_with_1h};
use super::super::provider::Provider;
use super::super::usage::{GrantUsage, GrantUsageSnapshot, TokenUsage};

pub(super) fn price_estimate_micros(
    table: &PricingTable,
    usage: Option<&GrantUsage>,
    provider: Provider,
    model: Option<&str>,
    tokens: &TokenUsage,
) -> u64 {
    let pricing = if let Some(pricing) = model.and_then(|m| table.pricing_for(m)) {
        pricing
    } else {
        if let Some(usage) = usage {
            usage.warn_fallback_pricing_once(provider, model);
        }
        FALLBACK_PRICING
    };
    price_usage_micros_with_1h(provider, pricing, tokens, 0)
}

/// Micro-USD charge for an estimate: the model price (or fallback rate)
/// applied to the estimated usage after `relayed_bytes` of response.
pub(crate) fn estimate_charge_micros(
    table: &PricingTable,
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) -> u64 {
    let tokens = estimate.unreported_usage(relayed_bytes);
    price_estimate_micros(table, None, provider, model, &tokens)
}

pub(crate) fn charge_unreported(
    table: &PricingTable,
    usage: &GrantUsage,
    provider: Provider,
    model: Option<&str>,
    estimate: RequestEstimate,
    relayed_bytes: u64,
) {
    let tokens = estimate.unreported_usage(relayed_bytes);
    usage.charge(
        provider,
        price_estimate_micros(table, Some(usage), provider, model, &tokens),
    );
    usage.cost_unknown.store(true, Ordering::SeqCst);
}

/// Reconciles the proxy's tracked cost with `omp`'s self-reported cost
/// into the task's recorded `cost_usd`. The proxy is the source of truth:
/// it charges every billable response, by estimate when usage or price is
/// unknown, and the result is at least that floor. `omp`'s figure (spoofable
/// by a compromised agent's stdout) may only raise it, never lower it, and
/// stands alone only when the proxy relayed nothing that costs money.
#[must_use]
pub fn reconcile_task_cost(
    snapshot: &GrantUsageSnapshot,
    omp_reported: Option<CostUsd>,
) -> Option<CostUsd> {
    if snapshot.known_cost_usd > CostUsd::ZERO {
        Some(
            snapshot
                .known_cost_usd
                .max(omp_reported.unwrap_or(CostUsd::ZERO)),
        )
    } else {
        omp_reported
    }
}
