//! Login methods: the GitHub identity provider and its allowlist.

use std::sync::Arc;

use anyhow::Result;
use factory_api::auth::LoginAllowlist;
use factory_api::github::GithubProvider;
use factory_core::identity::IdentityProvider;
use secrecy::ExposeSecret;
use tracing::warn;

use crate::ops::ServeArgs;

type IdentityProviderOrLogin = (Option<Arc<dyn IdentityProvider>>, Arc<LoginAllowlist>);

/// Resolves the identity provider + login allowlist. GitHub OAuth is
/// optional iff local login is enabled; with neither, startup fails closed.
pub(super) fn resolve_identity(opts: &ServeArgs) -> Result<IdentityProviderOrLogin> {
    let github_id = opts
        .github_client_id
        .clone()
        .filter(|s| !s.trim().is_empty());
    let github_secret = opts
        .github_client_secret
        .clone()
        .filter(|s| !s.expose_secret().trim().is_empty());
    let (github_client_id, github_client_secret) = match (github_id, github_secret) {
        (Some(id), Some(secret)) => (Some(id), Some(secret)),
        (None, None) => (None, None),
        _ => anyhow::bail!(
            "FACTORY_GITHUB_CLIENT_ID and FACTORY_GITHUB_CLIENT_SECRET must be set together"
        ),
    };
    let github_configured = github_client_id.is_some();
    if !github_configured && !opts.local_login {
        anyhow::bail!(
            "no login method configured: set FACTORY_GITHUB_CLIENT_ID/SECRET for GitHub \
             OAuth, or FACTORY_LOCAL_LOGIN=true for local username/password login \
             (refusing to start without authentication)"
        );
    }
    let allowlist = Arc::new(if github_configured {
        LoginAllowlist::parse(
            opts.allowed_github_user_ids.as_deref(),
            opts.allowed_github_org_ids.as_deref(),
            opts.allow_any_github_user,
        )
        .map_err(|e| {
            anyhow::anyhow!("invalid GitHub login allowlist: {e} (refusing to start fail-open)")
        })?
    } else {
        LoginAllowlist::default()
    });
    if allowlist.allow_any() {
        warn!(
            "FACTORY_ALLOW_ANY_GITHUB_USER=true: open registration — any GitHub user can log in and create a personal tenant"
        );
    }
    let identity_provider: Option<Arc<dyn IdentityProvider>> =
        if let (Some(id), Some(secret)) = (github_client_id, github_client_secret) {
            Some(Arc::new(GithubProvider::new(id, secret)?))
        } else {
            warn!("GitHub OAuth not configured; local login only");
            None
        };
    Ok((identity_provider, allowlist))
}
