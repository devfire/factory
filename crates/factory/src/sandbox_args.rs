//! Operator flags for per-sandbox resource limits.

use std::num::{NonZeroU32, NonZeroU64};

use anyhow::{Context, Result};
use factory_harness::SandboxLimits;

#[derive(Debug, clap::Args)]
pub(crate) struct SandboxLimitArgs {
    /// Memory limit per sandbox in bytes, swap disabled (default 4 GiB).
    #[arg(long, env = "FACTORY_SANDBOX_MEMORY_MAX_BYTES")]
    sandbox_memory_max_bytes: Option<NonZeroU64>,
    /// Process and thread limit per sandbox (default 2048).
    #[arg(long, env = "FACTORY_SANDBOX_PIDS_MAX")]
    sandbox_pids_max: Option<NonZeroU64>,
    /// CPU cores per sandbox (default 2).
    #[arg(long, env = "FACTORY_SANDBOX_CPUS")]
    sandbox_cpus: Option<NonZeroU32>,
    /// UNSAFE: run sandboxes without resource limits, for hosts lacking a
    /// systemd user session. One task can then exhaust the worker host.
    #[arg(long, env = "FACTORY_UNSAFE_DISABLE_SANDBOX_LIMITS")]
    unsafe_disable_sandbox_limits: bool,
}

impl SandboxLimitArgs {
    /// Resolves the limits and verifies that this host can enforce them.
    pub(crate) async fn resolve(&self) -> Result<SandboxLimits> {
        if self.unsafe_disable_sandbox_limits {
            tracing::warn!("sandbox resource limits are DISABLED");
            return Ok(SandboxLimits::Disabled);
        }
        let mut limits = SandboxLimits::default();
        if let SandboxLimits::Enforced {
            memory_max_bytes,
            pids_max,
            cpus,
        } = &mut limits
        {
            *memory_max_bytes = self.sandbox_memory_max_bytes.unwrap_or(*memory_max_bytes);
            *pids_max = self.sandbox_pids_max.unwrap_or(*pids_max);
            *cpus = self.sandbox_cpus.unwrap_or(*cpus);
        }
        limits.probe().await.context(
            "cannot enforce sandbox resource limits (needs systemd 254+ and a user session; \
             for a system service run `loginctl enable-linger` and set XDG_RUNTIME_DIR). \
             --unsafe-disable-sandbox-limits runs without them",
        )?;
        Ok(limits)
    }
}
