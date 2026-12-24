//! Operator flags for the host git connections made on tenants' behalf.

use anyhow::{Context, Result};
use factory_harness::{RemoteGuard, parse_egress_allowlist};

#[derive(Debug, clap::Args)]
pub(crate) struct GitRemoteArgs {
    /// Comma-separated trusted forge hosts (`host[:port]`, `*.suffix`
    /// wildcards) whose `repo_url` may resolve to RFC1918/CGNAT/ULA
    /// addresses, including internal names (`git.corp.internal`) and private
    /// IP literals. Set it on the worker: a run for an unlisted private host
    /// is accepted but fails at checkout.
    /// An entry without a port means 443; add `host:22` for SSH.
    /// Loopback and link-local/metadata addresses stay blocked.
    #[arg(long, env = "FACTORY_GIT_PRIVATE_ALLOWLIST", hide_env_values = true)]
    git_private_allowlist: Option<String>,
}

impl GitRemoteArgs {
    pub(crate) fn guard(&self) -> Result<RemoteGuard> {
        let allowlist =
            parse_egress_allowlist(self.git_private_allowlist.as_deref().unwrap_or_default())
                .context("invalid FACTORY_GIT_PRIVATE_ALLOWLIST")?;
        Ok(RemoteGuard::new(allowlist))
    }
}
