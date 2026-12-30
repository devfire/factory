mod capture;
mod command;
mod config;
mod git_trace;
mod hardening;
mod limits;
mod live;
mod live_omp;
mod nul;
mod omp_trace;
mod outcome;
mod providers;
mod publish;
pub(crate) mod quota;
mod repo_token;
mod runner;
mod seccomp;
mod session;

pub use config::{
    BubblewrapConfig, DEFAULT_MAX_CHECKOUT_BYTES, DEFAULT_MAX_MIRROR_TOTAL_BYTES,
    DEFAULT_MAX_MIRROR_TOTAL_BYTES_ALL_TENANTS, DEFAULT_MIRROR_MAX_AGE,
};
pub use hardening::SandboxHardening;
pub use limits::SandboxLimits;
pub use runner::BubblewrapRunner;

#[cfg(test)]
pub(crate) use command::{SandboxPaths, build_bwrap_command};

use factory_core::error::{HarnessError, HarnessErrorKind};
use nix::sys::memfd::{MFdFlags, memfd_create};
use std::ffi::CStr;
use std::fs::File;
use std::io::{Seek as _, Write as _};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// An anonymous in-memory file holding `bytes`, positioned at its start.
fn memfd(name: &CStr, bytes: &[u8]) -> std::io::Result<OwnedFd> {
    let mut file = File::from(memfd_create(name, MFdFlags::MFD_CLOEXEC)?);
    file.write_all(bytes)?;
    file.rewind()?;
    Ok(file.into())
}

pub(super) fn launch_err(message: impl Into<String>, retryable: bool) -> HarnessError {
    HarnessError::new(HarnessErrorKind::LaunchFailed {
        message: message.into(),
        retryable,
    })
}

pub(super) fn ws_err(message: impl Into<String>, retryable: bool) -> HarnessError {
    HarnessError::new(HarnessErrorKind::WorkspaceFailed {
        message: message.into(),
        retryable,
    })
}

/// Race a step (git checkout/publish/forge) against `cancel` and
/// `deadline`, mirroring `execute_git_publish`: the step is dropped on
/// cancel/timeout (its spawned git children have `kill_on_drop`).
pub(super) async fn cancellable<T>(
    fut: impl Future<Output = Result<T, HarnessError>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<T, HarnessError> {
    cancellable_with_flag(fut, deadline, cancel, &AtomicBool::new(false)).await
}

/// Like [`cancellable`], propagating `side_effect_started` onto the
/// returned `Cancelled` or `Timeout` error when the step had already
/// begun an outside effect (e.g. a git push or pull request creation).
pub(super) async fn cancellable_with_flag<T>(
    fut: impl Future<Output = Result<T, HarnessError>>,
    deadline: Instant,
    cancel: &CancellationToken,
    side_effect_started: &AtomicBool,
) -> Result<T, HarnessError> {
    let tag = |kind: HarnessErrorKind| {
        let err = HarnessError::new(kind);
        if side_effect_started.load(Ordering::SeqCst) {
            err.with_side_effect_started()
        } else {
            err
        }
    };
    tokio::select! {
        () = cancel.cancelled() => Err(tag(HarnessErrorKind::Cancelled)),
        () = tokio::time::sleep_until(deadline) => Err(tag(HarnessErrorKind::Timeout)),
        res = fut => res,
    }
}
pub(super) const OMP_SANDBOX_PATH: &str = "/opt/factory/bin/omp";
pub(super) const BRIDGE_SANDBOX_PATH: &str = "/opt/factory/bin/factory-netbridge";
/// Loopback port inside the sandbox that the netbridge listens on; the only
/// network endpoint a network-enabled sandbox can reach.
pub(super) const SANDBOX_PROXY_PORT: u16 = 43117;
pub(super) const PROXY_SOCKET_SANDBOX_PATH: &str = "/home/sandbox/.factory/proxy.sock";
/// Writable disk quota for one sandbox: growth of `/workspace` above its
/// pre-run checkout size, and total size of `/out` (which starts empty).
/// `/tmp` and `/home/sandbox` are additionally total-capped by tmpfs
/// `--size` mounts; `/workspace` and `/out` are host bind mounts with no
/// tmpfs cap, so this host-side quota (enforced by
/// `run_bwrap_and_capture` while the sandbox runs) is what bounds their
/// disk usage. The workspace forbids `unsafe` code, so `RLIMIT_FSIZE` via
/// `pre_exec` is unavailable; the quota watchdog is the safe equivalent.
pub(super) const SANDBOX_WRITABLE_QUOTA_BYTES: u64 = 1 << 30; // 1 GiB
/// Shortest pause between two quota watchdog checks of writable disk usage.
pub(super) const SANDBOX_QUOTA_CHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(500);
/// Longest pause between two quota watchdog checks, however slow a check is.
pub(super) const SANDBOX_QUOTA_CHECK_INTERVAL_MAX: std::time::Duration =
    std::time::Duration::from_secs(5);
/// Most entries (files, directories, symlinks) a quota walk visits before
/// it stops and reports over quota. Bounds the walk of a tree full of tiny
/// or empty files, which never trips a byte cap; also caps the number of
/// inodes the sandbox can create inside the quota.
pub(super) const SANDBOX_QUOTA_MAX_ENTRIES: u64 = 1_000_000;
