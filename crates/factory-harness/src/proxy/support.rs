use std::fmt::Write as _;

use factory_core::model::CostUsd;

use super::REDACTED;
use super::provider::Provider;
use super::usage::GrantUsageSnapshot;

/// Reconciles the proxy's tracked cost with `omp`'s self-reported cost
/// into the task's recorded `cost_usd`. The proxy is the source of truth:
/// whenever it knows any spend (provider-reported or table-priced), the
/// result is at least that floor — `omp`'s figure (spoofable by a
/// compromised agent's stdout) may only raise it, never lower it. When the
/// proxy knows nothing (unpriced model, or no response carried usage),
/// `omp`'s report is used as-is: the documented temporary gap for
/// unpriced direct-provider models.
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

/// Renders the per-task `models.yml` pointing every configured provider at
/// the proxy with the ephemeral token as its literal `apiKey`. Contains no
/// real provider key.
#[must_use]
pub fn render_models_yml(proxy_base_url: &str, token: &str, providers: &[Provider]) -> String {
    let mut out = String::from("providers:\n");
    for provider in providers {
        // Writing to a `String` is infallible.
        let write_result = write!(
            out,
            "  {}:\n    baseUrl: {}/{}{}\n    apiKey: {}\n",
            provider.segment(),
            proxy_base_url,
            provider.segment(),
            provider.base_url_suffix(),
            token
        );
        debug_assert!(write_result.is_ok(), "writing to a String cannot fail");
    }
    out
}

/// Why a model selector could not be resolved to a grant scope
/// (issue #52 Phase 2: scope resolution fails closed).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantScopeError {
    #[error(
        "no LLM providers are bound for this task: bind a tenant LLM provider connection to the workflow with `factory workflow bind-llm <workflow> --provider <kind>` (or pass it on an inline run; the worker needs FACTORY_SECRET_DECRYPTION_KEYS), or restart the worker with FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true and a provider key in its environment (OPENROUTER_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY, or GEMINI_API_KEY — loopback `factory dev` trusts these by default) — keys set only in the `factory run` client shell are not visible to the worker"
    )]
    NoProvidersBound,
    #[error("LLM provider `{provider}` named by model selector `{model}` is not bound for this task")]
    UnboundProvider { provider: Provider, model: String },
    #[error(
        "model selector `{model}` must name an explicit provider as `<provider>/<model>` \
         (anthropic, openai, openrouter, google/gemini, or bedrock)"
    )]
    MissingProvider { model: String },
}

/// Resolves the grant scope for a harness model selector, failing closed
/// (issue #52 Phase 2): only an explicit `<provider>/<model>` selector is
/// accepted (including the `gemini` alias and the
/// `openrouter/<vendor>/<model>` disambiguation, where the full remainder
/// is the model id). It pins that provider — [`GrantScopeError::UnboundProvider`]
/// when no credential is materialized for it, never a reroute to another
/// provider — and allows exactly the remainder as the request model.
/// Bare ids and fuzzy vendor prefixes (`meta/…`) are
/// [`GrantScopeError::MissingProvider`]: there is no "any bound provider"
/// scope. An empty available set is [`GrantScopeError::NoProvidersBound`].
///
/// # Errors
/// See [`GrantScopeError`].
pub fn resolve_grant_scope(
    model: &str,
    available: &[Provider],
) -> Result<(Vec<Provider>, String), GrantScopeError> {
    if available.is_empty() {
        return Err(GrantScopeError::NoProvidersBound);
    }
    let Some((prefix, rest)) = model.split_once('/') else {
        return Err(GrantScopeError::MissingProvider {
            model: model.to_owned(),
        });
    };
    let named = if prefix == Provider::OpenRouter.segment() {
        Some(Provider::OpenRouter)
    } else {
        Provider::ALL.iter().copied().find(|p| {
            p.segment() == prefix || (matches!(p, Provider::Google) && prefix == "gemini")
        })
    };
    let Some(provider) = named.filter(|_| !rest.trim().is_empty()) else {
        return Err(GrantScopeError::MissingProvider {
            model: model.to_owned(),
        });
    };
    if available.contains(&provider) {
        Ok((vec![provider], rest.to_owned()))
    } else {
        Err(GrantScopeError::UnboundProvider {
            provider,
            model: model.to_owned(),
        })
    }
}

/// Replaces every occurrence of each secret (len >= 4) in `text`.
#[must_use]
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    // Longest first: a shorter substring secret must not break matching of
    // a longer one that contains it.
    let mut sorted: Vec<&str> = secrets
        .iter()
        .map(String::as_str)
        .filter(|s| s.len() >= 4)
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut out = text.to_owned();
    for secret in sorted {
        out = out.replace(secret, REDACTED);
    }
    out
}

/// Recursively scrubs secret values from JSON string values.
pub fn redact_json_value(value: &mut serde_json::Value, secrets: &[String]) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_secrets(s, secrets);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, secrets);
            }
        }
        serde_json::Value::Object(map) => {
            // Keys can carry secrets too (e.g. a secret used as a field name).
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(mut value) = map.remove(&key) {
                    redact_json_value(&mut value, secrets);
                    map.insert(redact_secrets(&key, secrets), value);
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}
