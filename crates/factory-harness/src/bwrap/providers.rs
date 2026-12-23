use super::launch_err;
use crate::proxy::{Provider, ProviderConfig, resolve_grant_scope};
use factory_core::error::HarnessError;
use factory_core::model::{CostUsd, HarnessCommand, HarnessRequest};

pub(super) fn push_unique_secrets(
    target: &mut Vec<String>,
    values: impl IntoIterator<Item = String>,
) {
    for value in values {
        if !value.is_empty() && !target.contains(&value) {
            target.push(value);
        }
    }
}

/// Appends a federated (Bedrock) tenant credential to `merged`, unless
/// a config for Bedrock is already present (first offer wins).
pub(super) fn push_federated_offer(
    merged: &mut Vec<(ProviderConfig, Option<uuid::Uuid>)>,
    offer: &factory_core::model::LlmCredentialOffer,
    federated: &factory_core::llm_bedrock::FederatedCredential,
) {
    let provider = Provider::Bedrock;
    if merged.iter().any(|(c, _)| c.provider == provider) {
        tracing::warn!(
            provider = %provider,
            "duplicate tenant credential for provider; keeping the first"
        );
        return;
    }
    // `federated.region` is a validated `AwsRegion`; construct and
    // verify the exact partition-matched Bedrock Runtime HTTPS URL
    // before minting signed credentials into the proxy grant.
    match federated.region.bedrock_runtime_url() {
        Ok(upstream_base) => merged.push((
            ProviderConfig {
                provider,
                upstream_base,
                api_key: secrecy::SecretString::from(String::new()),
                bedrock: Some(crate::proxy::BedrockAuth {
                    access_key_id: federated.access_key_id.clone(),
                    secret_access_key: federated.secret_access_key.clone(),
                    session_token: federated.session_token.clone(),
                    region: federated.region.clone(),
                }),
            },
            Some(offer.connection_id),
        )),
        Err(err) => tracing::warn!(
            provider = %provider,
            error = %err,
            "skipping tenant credential with invalid bedrock upstream"
        ),
    }
}

/// Appends an API-key tenant credential to `merged`, unless a config
/// for its provider is already present (first offer wins).
pub(super) fn push_api_key_offer(
    merged: &mut Vec<(ProviderConfig, Option<uuid::Uuid>)>,
    offer: &factory_core::model::LlmCredentialOffer,
    secret: &secrecy::SecretString,
) {
    match Provider::from_kind_str(offer.kind.as_str()) {
        Some(Provider::Bedrock) => tracing::warn!(
            kind = offer.kind.as_str(),
            "skipping non-federated credential for bedrock provider"
        ),
        Some(provider) if !merged.iter().any(|(c, _)| c.provider == provider) => {
            match url::Url::parse(provider.default_upstream()) {
                Ok(upstream_base) => merged.push((
                    ProviderConfig {
                        provider,
                        upstream_base,
                        api_key: secret.clone(),
                        bedrock: None,
                    },
                    Some(offer.connection_id),
                )),
                Err(err) => tracing::warn!(
                    provider = %provider,
                    error = %err,
                    "skipping tenant credential with invalid default upstream"
                ),
            }
        }
        Some(provider) => tracing::warn!(
            provider = %provider,
            "duplicate tenant credential for provider; keeping the first"
        ),
        None => tracing::warn!(
            kind = offer.kind.as_str(),
            "tenant credential kind has no proxy provider (Phase 3)"
        ),
    }
}

pub(super) struct ResolvedProviderConfigs {
    pub(super) grant_configs: Vec<ProviderConfig>,
    pub(super) allowed_model: Option<String>,
    pub(super) max_cost: CostUsd,
    pub(super) scoped_providers: Vec<Provider>,
    pub(super) scoped_connections: Vec<(Provider, Option<uuid::Uuid>)>,
}

pub(super) fn resolve_provider_configs(
    req: &HarnessRequest,
    proxy_providers: Option<&[ProviderConfig]>,
) -> Result<ResolvedProviderConfigs, HarnessError> {
    let HarnessCommand::OmpYolo {
        model,
        max_cost_usd,
        ..
    } = &req.command
    else {
        return Ok(ResolvedProviderConfigs {
            grant_configs: Vec::new(),
            allowed_model: None,
            max_cost: CostUsd::ZERO,
            scoped_providers: Vec::new(),
            scoped_connections: Vec::new(),
        });
    };

    // Tenant-bound credentials first (decrypted at task start by the worker);
    // trusted env-global configs fill providers the tenant did not bind —
    // never the reverse (issue #52 Phase 2).
    // Each entry carries its chosen connection id (issue #83): the first
    // offer for a provider wins for *both* execution and attribution, so
    // a duplicate offer can never bill a different connection than the
    // one whose credential was minted into the grant.
    let mut merged: Vec<(ProviderConfig, Option<uuid::Uuid>)> = Vec::new();
    for offer in &req.llm_credentials {
        match &offer.material {
            factory_core::llm_provider::CredentialMaterial::Federated(federated) => {
                push_federated_offer(&mut merged, offer, federated);
            }
            factory_core::llm_provider::CredentialMaterial::ApiKey(secret) => {
                push_api_key_offer(&mut merged, offer, secret);
            }
        }
    }

    let env_configs =
        proxy_providers.map_or_else(ProviderConfig::from_env, <[ProviderConfig]>::to_vec);
    for config in env_configs {
        if !merged.iter().any(|(c, _)| c.provider == config.provider) {
            merged.push((config, None));
        }
    }

    let available: Vec<Provider> = merged.iter().map(|(c, _)| c.provider).collect();
    let (scoped_providers, allowed) = resolve_grant_scope(model, &available).map_err(|err| {
        launch_err(
            format!("llm provider scope resolution failed: {err}"),
            false,
        )
    })?;
    let scoped_entries: Vec<(ProviderConfig, Option<uuid::Uuid>)> = merged
        .into_iter()
        .filter(|(c, _)| scoped_providers.contains(&c.provider))
        .collect();
    let scoped_connections: Vec<(Provider, Option<uuid::Uuid>)> = scoped_entries
        .iter()
        .map(|(c, conn)| (c.provider, *conn))
        .collect();
    let grant_configs = scoped_entries.into_iter().map(|(c, _)| c).collect();

    Ok(ResolvedProviderConfigs {
        grant_configs,
        allowed_model: Some(allowed),
        max_cost: *max_cost_usd,
        scoped_providers,
        scoped_connections,
    })
}
