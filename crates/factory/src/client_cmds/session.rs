//! The stored CLI session: who it is, which tenant it acts in, ending it.

use anyhow::{Context, Result};
use factory_api::client::ClientError;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json};
use crate::terminal::print_untrusted;

/// `factory logout` — revoke the CLI session server-side, drop the file.
pub(crate) async fn cmd_logout(api: &ApiClientArgs) -> Result<()> {
    let mut revocation_failed = None;
    match build_client(api) {
        Ok(client) => {
            // A 401 means the session is already dead: nothing to revoke.
            if let Err(err) = client.logout().await
                && !matches!(&err, ClientError::Api { status, .. } if status.as_u16() == 401)
            {
                revocation_failed = Some(err);
            }
        }
        Err(err) => eprintln!("warning: {err:#}"),
    }
    crate::credentials::clear(&api.resolved_api_url())
        .context("failed to remove stored CLI credentials")?;
    if let Some(err) = revocation_failed {
        anyhow::bail!("server-side revocation failed ({err}); local credentials were removed");
    }
    print_untrusted("Logged out.\n")?;
    Ok(())
}

/// `factory whoami` — prints user, active tenant, and role as JSON.
pub(crate) async fn cmd_whoami(api: &ApiClientArgs) -> Result<()> {
    let client = build_client(api)?;
    let me = client.me().await.context("whoami failed")?;
    print_json(&me)
}

/// `factory tenant use <slug>` — rotate the stored session to a tenant.
pub(crate) async fn cmd_tenant_use(api: &ApiClientArgs, slug: &str) -> Result<()> {
    let client = build_client(api)?;
    let token = client
        .switch_tenant(slug)
        .await
        .context("tenant switch failed")?;
    crate::credentials::save(&token, &api.resolved_api_url())
        .context("failed to store credentials")?;
    print_untrusted(&format!("Active tenant: {slug}\n"))?;
    Ok(())
}
