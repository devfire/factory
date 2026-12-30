use super::hardening::SandboxHardening;
use super::limits::SandboxLimits;
use crate::git::RemoteGuard;
use crate::proxy::{EgressHost, GrantLimits, Provider, ProviderConfig};
use factory_core::forge::ForgeTaskApi;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default [`BubblewrapConfig::max_checkout_bytes`].
pub const DEFAULT_MAX_CHECKOUT_BYTES: u64 = 10 << 30;

/// Default [`BubblewrapConfig::max_mirror_total_bytes`].
pub const DEFAULT_MAX_MIRROR_TOTAL_BYTES: u64 = 64 << 30;

/// Default [`BubblewrapConfig::max_mirror_total_bytes_all_tenants`].
pub const DEFAULT_MAX_MIRROR_TOTAL_BYTES_ALL_TENANTS: u64 = 256 << 30;

/// Default [`BubblewrapConfig::mirror_max_age`]: 30 days.
pub const DEFAULT_MIRROR_MAX_AGE: std::time::Duration = std::time::Duration::from_hours(720);

/// Configuration for the Bubblewrap (`bwrap`) sandbox harness.
#[derive(Debug, Clone)]
pub struct BubblewrapConfig {
    pub bwrap_bin: PathBuf,
    pub omp_bin: PathBuf,
    /// Route `OmpYolo` LLM calls through the host-side credential proxy
    /// (real provider keys never enter the sandbox). Disable only for
    /// offline development; sandboxed `omp` then receives no credentials.
    pub llm_proxy_enabled: bool,
    /// Explicit proxy provider credentials; `None` loads them from the
    /// worker process environment (`ProviderConfig::from_env`).
    pub proxy_providers: Option<Vec<ProviderConfig>>,
    /// Path to the `factory-netbridge` binary bound into network-enabled
    /// sandboxes (defaults to a sibling of the current executable).
    pub bridge_bin: PathBuf,
    /// Extra egress endpoints (e.g. MCP servers) sandboxed tasks may reach
    /// through proxy `CONNECT` tunnels. Provider APIs are always reachable
    /// via the credential-proxy routes; everything else is refused.
    pub egress_allowlist: Vec<EgressHost>,
    /// Providers allowed to run server-side tools, connectors, plugins and
    /// URL fetches. Empty (the default) denies them: they bypass
    /// `egress_allowlist` and the MCP tool policy.
    pub provider_hosted_tools: Vec<Provider>,
    /// Private-network MCP hosts allowed via `FACTORY_MCP_PRIVATE_ALLOWLIST`.
    pub mcp_private_allowlist: Vec<EgressHost>,
    /// Hard per-task proxy caps (request count + concurrency) minted into
    /// every grant. Request-body size is capped inside the proxy; USD
    /// enforcement there is soft/post-hoc (provider-reported cost only).
    pub proxy_grant_limits: GrantLimits,
    /// The deployment's GitHub App. Without it, runs on connected
    /// repositories fail closed and no run can open a change request.
    pub forge: Option<Arc<dyn ForgeTaskApi>>,
    /// Which addresses host git may reach for a tenant's `repo_url`. The
    /// default allows public addresses only.
    pub remote_guard: RemoteGuard,
    /// Explicit opt-in root of a dedicated, sanitized toolchain/cache tree
    /// bound read-only into `Command` sandboxes (see `toolchain_binds` for
    /// the layout). `None` (the default) binds no host toolchain/cache at
    /// all: the worker's `$HOME/.cargo` / `$HOME/.rustup` are never
    /// discovered or mounted, so host credentials and other tenants'
    /// cached sources cannot leak into a sandbox.
    pub toolchain_dir: Option<PathBuf>,
    /// Host-only directory of per-tenant repository mirrors that checkouts
    /// are cloned from. `None` clones from the remote for every task. It
    /// must never be inside anything bound into a sandbox.
    pub mirror_dir: Option<PathBuf>,
    /// Largest mirror, git directory or worktree a checkout may produce.
    pub max_checkout_bytes: u64,
    /// Largest total size of one tenant's mirrors. Beyond it, the least
    /// recently used unlocked mirrors are evicted after a refresh.
    pub max_mirror_total_bytes: u64,
    /// Largest total size of all tenants' mirrors on this worker. Beyond
    /// it, the least recently used unlocked mirrors are evicted across
    /// every tenant directory after any tenant's refresh. `0` disables.
    pub max_mirror_total_bytes_all_tenants: u64,
    /// Mirrors not used for longer than this are evicted regardless of
    /// size totals, so mirrors of deleted or idle tenants cannot pin
    /// disk forever.
    pub mirror_max_age: std::time::Duration,
    /// Memory, process-count and CPU limits for each sandbox.
    pub resource_limits: SandboxLimits,
    /// Seccomp filter and nested user namespace lockdown for each sandbox.
    pub hardening: SandboxHardening,
}

impl Default for BubblewrapConfig {
    fn default() -> Self {
        let default_omp = std::env::var_os("HOME").map_or_else(
            || PathBuf::from("/usr/local/bin/omp"),
            |h| PathBuf::from(h).join(".local/bin/omp"),
        );
        Self {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            omp_bin: default_omp,
            llm_proxy_enabled: true,
            proxy_providers: None,
            bridge_bin: default_bridge_bin(),
            egress_allowlist: Vec::new(),
            provider_hosted_tools: Vec::new(),
            mcp_private_allowlist: Vec::new(),
            proxy_grant_limits: GrantLimits::default(),
            forge: None,
            remote_guard: RemoteGuard::default(),
            toolchain_dir: None,
            mirror_dir: None,
            max_checkout_bytes: DEFAULT_MAX_CHECKOUT_BYTES,
            max_mirror_total_bytes: DEFAULT_MAX_MIRROR_TOTAL_BYTES,
            max_mirror_total_bytes_all_tenants: DEFAULT_MAX_MIRROR_TOTAL_BYTES_ALL_TENANTS,
            mirror_max_age: DEFAULT_MIRROR_MAX_AGE,
            resource_limits: SandboxLimits::default(),
            hardening: SandboxHardening::default(),
        }
    }
}

fn default_bridge_bin() -> PathBuf {
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("factory-netbridge")))
        .filter(|path| path.is_absolute());
    if let Some(path) = sibling.as_ref().filter(|path| path.is_file()) {
        return path.clone();
    }
    let system_path = PathBuf::from("/usr/local/bin/factory-netbridge");
    if system_path.is_file() {
        return system_path;
    }
    sibling.unwrap_or(system_path)
}

/// Read-only toolchain binds exposed to `Command` sandboxes, as
/// `((flag, host_path, sandbox_path))` triples.
///
/// Binds come only from the operator-configured, dedicated sanitized
/// `toolchain_dir` (explicit opt-in via `BubblewrapConfig::toolchain_dir`
/// / `FACTORY_TOOLCHAIN_DIR`) with this layout:
///
/// ```text
/// <toolchain_dir>/cargo/bin        -> /home/sandbox/.cargo/bin
/// <toolchain_dir>/cargo/registry   -> /home/sandbox/.cargo/registry
/// <toolchain_dir>/rustup           -> /home/sandbox/.rustup
/// ```
///
/// The operator prepares that tree as a sanitized copy (toolchains and
/// the public crate cache only). The worker's `$HOME/.cargo` is never
/// discovered: `cargo/git` checkouts (private source and credentialed
/// remote URLs), `credentials.toml`/`config.toml`, and other tenants'
/// cached crates therefore cannot leak into a sandbox. The sandbox
/// `.cargo` root itself is sandbox-local (on the `/home/sandbox` tmpfs),
/// so cargo can still write its global-cache/lock state without touching
/// the host.
pub(super) fn toolchain_binds(
    toolchain_dir: Option<&Path>,
    is_command: bool,
) -> Vec<(&'static str, PathBuf, &'static str)> {
    let Some(root) = toolchain_dir.filter(|_| is_command) else {
        return Vec::new();
    };
    let mut binds = Vec::new();
    for (name, sandbox_path) in [
        ("bin", "/home/sandbox/.cargo/bin"),
        ("registry", "/home/sandbox/.cargo/registry"),
    ] {
        let src = root.join("cargo").join(name);
        if src.is_dir() {
            binds.push(("--ro-bind", src, sandbox_path));
        }
    }
    let rustup = root.join("rustup");
    if rustup.is_dir() {
        binds.push(("--ro-bind", rustup, "/home/sandbox/.rustup"));
    }
    binds
}

#[cfg(test)]
mod tests {
    use super::toolchain_binds;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn toolchain_binds_are_explicit_opt_in_and_exclude_cargo_secrets() {
        // No opt-in: nothing is bound, even if $HOME/.cargo exists on the
        // host (this function never looks at $HOME).
        assert_eq!(
            toolchain_binds(None, true),
            [] as [(&str, PathBuf, &str); 0]
        );

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for sub in [
            "cargo/bin",
            "cargo/registry",
            "cargo/git",
            "rustup/toolchains",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        // Secrets and private checkouts that must never be bound.
        fs::write(root.join("cargo/credentials.toml"), "secret").unwrap();
        fs::write(root.join("cargo/config.toml"), "secret").unwrap();
        fs::write(root.join("cargo/git/db-config"), "secret").unwrap();

        let binds = toolchain_binds(Some(root), true);

        assert!(binds.iter().all(|(flag, _, _)| *flag == "--ro-bind"));
        assert!(
            binds.iter().all(|(_, src, _)| src.starts_with(root)),
            "binds must come only from the explicit toolchain_dir: {binds:?}"
        );
        assert!(
            binds.iter().all(|(_, src, _)| {
                let s = src.to_string_lossy();
                !s.contains("git") && !s.contains("credentials.toml") && !s.contains("config.toml")
            }),
            "cargo/git and credential files must not be bound: {binds:?}"
        );
        assert!(
            binds.iter().all(|(_, src, _)| *src != root.join("cargo")),
            "whole cargo dir must not be bound"
        );
        let dsts: Vec<&str> = binds.iter().map(|(_, _, dst)| *dst).collect();
        assert!(dsts.contains(&"/home/sandbox/.cargo/bin"));
        assert!(dsts.contains(&"/home/sandbox/.cargo/registry"));
        assert!(dsts.contains(&"/home/sandbox/.rustup"));
        assert!(!dsts.contains(&"/home/sandbox/.cargo/git"));

        assert_eq!(
            toolchain_binds(Some(root), false),
            [] as [(&str, PathBuf, &str); 0]
        );
    }
}
