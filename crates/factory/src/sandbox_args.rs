//! Operator flags for per-sandbox resource limits and hardening.

use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use anyhow::{Context, Result};
use factory_harness::{SandboxHardening, SandboxLimits};

#[derive(Debug, clap::Args)]
pub(crate) struct SandboxArgs {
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
    /// UNSAFE: run sandboxes without the seccomp filter and with nested user
    /// namespaces allowed, for hosts whose kernel or `bwrap` cannot apply them.
    #[arg(long, env = "FACTORY_UNSAFE_DISABLE_SANDBOX_HARDENING")]
    unsafe_disable_sandbox_hardening: bool,
}

/// What every sandbox of this worker is subject to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SandboxPolicy {
    pub(crate) limits: SandboxLimits,
    pub(crate) hardening: SandboxHardening,
}

impl SandboxArgs {
    /// Resolves the policy and verifies that this host can enforce it.
    pub(crate) async fn resolve(&self, bwrap_bin: &Path) -> Result<SandboxPolicy> {
        let limits = self.resolve_limits().await?;
        let hardening = if self.unsafe_disable_sandbox_hardening {
            tracing::warn!("sandbox seccomp filter and user namespace lockdown are DISABLED");
            SandboxHardening::Disabled
        } else {
            SandboxHardening::Enforced
        };
        hardening.probe(bwrap_bin, limits).await.context(
            "cannot harden sandboxes (needs bwrap 0.8+, not setuid, unprivileged user \
             namespaces and seccomp; x86_64 or aarch64). \
             --unsafe-disable-sandbox-hardening runs without it",
        )?;
        Ok(SandboxPolicy { limits, hardening })
    }

    async fn resolve_limits(&self) -> Result<SandboxLimits> {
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
