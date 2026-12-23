//! Kernel attack-surface reduction: a mandatory user namespace that cannot
//! create nested ones (`bwrap --disable-userns`) plus the [`seccomp`]
//! filter, handed to `bwrap` on an inherited descriptor.

use super::command::{apply_base_bwrap_mounts, apply_sandbox_base_args};
use super::limits::SandboxLimits;
use super::{launch_err, seccomp};
use command_fds::{CommandFdExt as _, FdMapping};
use factory_core::error::HarnessError;
use nix::sys::memfd::{MFdFlags, memfd_create};
use std::fs::File;
use std::io::{Seek as _, Write as _};
use std::os::fd::{OwnedFd, RawFd};
use std::path::Path;
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::process::Command;

/// Descriptor number of the filter in the child: above anything `systemd-run`
/// or the limits supervisor shell allocates for themselves.
const FILTER_FD: RawFd = 100;

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

static FILTER: LazyLock<Result<Vec<u8>, String>> =
    LazyLock::new(|| seccomp::compile().map_err(|e| e.to_string()));

/// Hardening applied to every sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SandboxHardening {
    /// Fail closed unless nested user namespaces can be disabled and the
    /// seccomp filter loaded.
    #[default]
    Enforced,
    /// Explicit unsafe opt-out: no seccomp filter, nested user namespaces
    /// allowed, and no user namespace at all where the host refuses one.
    Disabled,
}

impl SandboxHardening {
    /// Adds the `bwrap` namespace and filter arguments. A command built with
    /// these must also get [`Self::attach_filter`], or `bwrap` refuses to run.
    pub(super) fn apply_args(self, cmd: &mut Command) {
        match self {
            Self::Enforced => {
                cmd.args(["--unshare-user", "--disable-userns", "--seccomp"])
                    .arg(FILTER_FD.to_string());
            }
            Self::Disabled => {
                cmd.arg("--unshare-user-try");
            }
        }
    }

    /// Passes the filter to the process that is actually spawned, i.e. after
    /// any [`SandboxLimits::wrap`]; the descriptor is inherited down to `bwrap`.
    pub(super) fn attach_filter(self, cmd: &mut Command) -> Result<(), HarnessError> {
        if self == Self::Disabled {
            return Ok(());
        }
        let filter = FILTER
            .as_deref()
            .map_err(|e| launch_err(format!("failed to build seccomp filter: {e}"), false))?;
        attach_fd(cmd, filter)
    }

    /// Verifies that this host can apply the hardening, including passing the
    /// filter through the `limits` wrapper, so that a worker can refuse to
    /// start instead of failing every task it claims.
    ///
    /// # Errors
    /// `LaunchFailed` if `bwrap` cannot set up a hardened sandbox.
    pub async fn probe(self, bwrap_bin: &Path, limits: SandboxLimits) -> Result<(), HarnessError> {
        if self == Self::Disabled {
            return Ok(());
        }
        let dir = tempfile::tempdir()
            .map_err(|e| launch_err(format!("failed to create probe dir: {e}"), true))?;
        let mut cmd = Command::new(bwrap_bin);
        apply_base_bwrap_mounts(&mut cmd);
        cmd.args(["--dir", "/workspace", "--unshare-net"]);
        apply_sandbox_base_args(&mut cmd, "/usr/bin:/bin", &[], self);
        cmd.args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut cmd = limits.wrap(cmd, &dir.path().join("limits"));
        self.attach_filter(&mut cmd)?;
        let output = tokio::time::timeout(PROBE_TIMEOUT, cmd.output())
            .await
            .map_err(|_| launch_err("sandbox hardening probe timed out", true))?
            .map_err(|e| launch_err(format!("failed to run sandbox probe: {e}"), true))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(launch_err(
                format!(
                    "sandbox hardening unavailable ({}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                true,
            ))
        }
    }
}

/// Maps a fresh in-memory copy of `filter` to [`FILTER_FD`]: `bwrap` consumes
/// the descriptor, so every spawn needs its own.
fn attach_fd(cmd: &mut Command, filter: &[u8]) -> Result<(), HarnessError> {
    let memfd = || -> std::io::Result<OwnedFd> {
        let mut file = File::from(memfd_create(c"factory-seccomp", MFdFlags::MFD_CLOEXEC)?);
        file.write_all(filter)?;
        file.rewind()?;
        Ok(file.into())
    };
    let parent_fd =
        memfd().map_err(|e| launch_err(format!("failed to stage seccomp filter: {e}"), true))?;
    cmd.fd_mappings(vec![FdMapping {
        parent_fd,
        child_fd: FILTER_FD,
    }])
    .map_err(|e| launch_err(format!("failed to pass seccomp filter: {e}"), false))?;
    Ok(())
}

#[cfg(test)]
mod tests;
