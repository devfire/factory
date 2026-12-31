//! Validation of `serve` options into the API's [`ApiConfig`].

use std::time::Duration;

use anyhow::{Context, Result};
use factory_api::{ApiConfig, IpCidr};
use factory_core::local_auth;
use secrecy::ExposeSecret;

use crate::ops::ServeArgs;

pub(super) fn api_config(opts: &ServeArgs) -> Result<ApiConfig> {
    let trusted_proxy_cidrs: Vec<IpCidr> = opts
        .trusted_proxy_cidrs
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(IpCidr::parse)
                .collect::<Result<Vec<_>, _>>()
                .context("invalid FACTORY_TRUSTED_PROXY_CIDRS entry")
        })
        .transpose()?
        .unwrap_or_default();
    let public_base_url = opts
        .public_base_url
        .as_deref()
        .map(|value| {
            let url = url::Url::parse(value.trim())
                .context("invalid FACTORY_PUBLIC_BASE_URL")?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                anyhow::bail!(
                    "FACTORY_PUBLIC_BASE_URL must be an http(s) origin like https://factory.example.com (no path, query, or credentials)"
                );
            }
            Ok(url)
        })
        .transpose()?;
    let oidc_issuer = crate::ops::trace_export::resolve_oidc_issuer(
        opts.oidc_issuer.as_deref(),
        public_base_url.as_ref(),
    )?;
    Ok(ApiConfig {
        oidc_issuer,
        allow_local_repos: opts.allow_local_repos,
        max_concurrency: opts.max_concurrency.get(),
        drain_timeout: Duration::from_secs(opts.drain_timeout_secs.get()),
        trusted_proxy_cidrs,
        public_base_url,
        local_login_enabled: opts.local_login,
        local_operator: opts
            .local_login
            .then(|| local_auth::normalize_username(&opts.local_username))
            .flatten(),
        github_webhook_secret: opts
            .github_app_webhook_secret
            .clone()
            .filter(|s| !s.expose_secret().trim().is_empty()),
        ..ApiConfig::default()
    })
}
