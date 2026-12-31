//! Provider configuration loading, `models.yml` rendering, and fail-closed
//! grant scope resolution.

use secrecy::{ExposeSecret as _, SecretString};
use std::fmt::Write as _;
use url::Url;

use super::super::REDACTED;
use super::{BedrockAuth, Provider};

/// Real credential + upstream for one provider, held only by the proxy.
#[derive(Clone)]
pub struct ProviderConfig {
    pub provider: Provider,
    pub upstream_base: Url,
    pub api_key: SecretString,
    /// Federated Bedrock credentials (Phase 3); `None` for every
    /// bearer-key provider.
    pub bedrock: Option<BedrockAuth>,
}

impl ProviderConfig {
    /// All secret-bearing values (api key + federated components), for
    /// per-task output redaction.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        let mut values = vec![self.api_key.expose_secret().to_owned()];
        if let Some(bedrock) = &self.bedrock {
            values.extend(bedrock.secret_values());
        }
        values
    }
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("provider", &self.provider)
            .field("upstream_base", &self.upstream_base.as_str())
            .field("api_key", &REDACTED)
            .field("bedrock", &self.bedrock)
            .finish()
    }
}

impl ProviderConfig {
    /// Loads every provider whose real key is present in the process env.
    #[must_use]
    pub fn from_env() -> Vec<Self> {
        Provider::ALL
            .iter()
            // Bedrock has no env-global key (federated per tenant, Phase 3).
            .filter(|&&provider| provider != Provider::Bedrock)
            .filter_map(|&provider| {
                let key = std::env::var(provider.env_var()).ok()?;
                if key.trim().is_empty() {
                    return None;
                }
                let upstream_base = Url::parse(provider.default_upstream()).ok()?;
                Some(Self {
                    provider,
                    upstream_base,
                    api_key: SecretString::from(key),
                    bedrock: None,
                })
            })
            .collect()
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
    #[error(
        "LLM provider `{provider}` named by model selector `{model}` is not bound for this task"
    )]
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
