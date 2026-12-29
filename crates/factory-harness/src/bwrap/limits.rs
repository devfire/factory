//! Per-sandbox memory, process-count and CPU limits (cgroup v2).
//!
//! Each sandbox runs in its own transient systemd user scope. A `/bin/sh`
//! supervisor stays inside the scope with `bwrap` so that it can refuse to
//! start when a limit is not in force (systemd silently ignores properties
//! of undelegated controllers) and read the breach counters before the
//! cgroup disappears.

use super::launch_err;
use factory_core::error::{HarnessError, HarnessErrorKind};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const SUPERVISOR: &str = r#"
report=$1; shift
IFS= read -r cg < /proc/self/cgroup
d=/sys/fs/cgroup${cg#0::}
for f in memory.max memory.swap.max pids.max cpu.max; do
    v=; read -r v _ < "$d/$f"
    case $v in ''|max) echo "unenforced $f" > "$report"; exit 125;; esac
done
(unset XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS; exec "$@")
rc=$?
{
    while read -r k v; do [ "$k" != oom_kill ] || echo "oom_kill $v"; done < "$d/memory.events"
    while read -r k v; do [ "$k" != max ] || echo "pids_max $v"; done < "$d/pids.events"
} > "$report"
exit $rc
"#;

/// The only host environment `systemd-run --user` needs to reach its manager.
const BUS_ENV: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Resource limits applied to every sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxLimits {
    /// Fail closed unless all limits can be applied.
    Enforced {
        memory_max_bytes: NonZeroU64,
        pids_max: NonZeroU64,
        cpus: NonZeroU32,
    },
    /// Explicit unsafe opt-out: one task can exhaust the worker host.
    Disabled,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self::Enforced {
            memory_max_bytes: NonZeroU64::MIN.saturating_add((4 << 30) - 1),
            pids_max: NonZeroU64::MIN.saturating_add(2047),
            cpus: NonZeroU32::MIN.saturating_add(1),
        }
    }
}

impl SandboxLimits {
    /// Wraps `inner` (program and arguments only) in a limited scope. The
    /// supervisor writes its findings to `report`, a host path that must not
    /// be visible inside the sandbox. `name` identifies the scope in the host
    /// journal, so it must not carry tenant content.
    pub(super) fn wrap(self, inner: Command, report: &Path, name: &str) -> Command {
        let Self::Enforced {
            memory_max_bytes,
            pids_max,
            cpus,
        } = self
        else {
            return inner;
        };
        let mut cmd = Command::new("systemd-run");
        // The host `PATH` locates `systemd-run`; nothing else is inherited.
        cmd.env_clear();
        for var in BUS_ENV.into_iter().chain(["PATH"]) {
            if let Some(value) = std::env::var_os(var) {
                cmd.env(var, value);
            }
        }
        // `--expand-environment=no` (systemd 254+): `$` in argv stays literal.
        cmd.args(["--user", "--scope", "--quiet", "--collect"])
            .arg("--expand-environment=no")
            // The default description is the whole command line, which systemd
            // writes to the host journal.
            .arg(format!("--description=factory-sandbox-{name}"))
            .arg(format!("--property=MemoryMax={memory_max_bytes}"))
            .arg("--property=MemorySwapMax=0")
            .arg(format!("--property=TasksMax={pids_max}"))
            .arg(format!(
                "--property=CPUQuota={}%",
                u64::from(cpus.get()).saturating_mul(100)
            ))
            // An OOM kill must not stop the scope before it is reported.
            .arg("--property=OOMPolicy=continue")
            .args(["--", "/bin/sh", "-c", SUPERVISOR, "factory-limits"])
            .arg(report)
            .arg(inner.as_std().get_program())
            .args(inner.as_std().get_args())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd
    }

    /// Interprets the supervisor's report for a command that exited by itself.
    pub(super) fn check(
        self,
        report: &Path,
        exit_code: i32,
        stdout: &str,
        stderr: &str,
    ) -> Result<(), HarnessError> {
        if self == Self::Disabled {
            return Ok(());
        }
        let Ok(report) = std::fs::read_to_string(report) else {
            return Err(launch_err(
                format!("sandbox resource limits unavailable: {}", stderr.trim()),
                true,
            ));
        };
        let mut breached = None;
        for line in report.lines() {
            match line.split_once(' ') {
                Some(("unenforced", file)) => {
                    return Err(launch_err(
                        format!("sandbox resource limit {file} is not delegated to this worker"),
                        true,
                    ));
                }
                Some(("oom_kill", n)) if n != "0" => breached = Some("memory"),
                Some(("pids_max", n)) if n != "0" => breached = Some("process count"),
                _ => {}
            }
        }
        match breached {
            Some(resource) if exit_code != 0 => Err(HarnessError::new(
                HarnessErrorKind::ResourceLimitExceeded { resource },
            )
            .with_captured_output(
                stdout.to_owned(),
                stderr.to_owned(),
                Some(exit_code),
            )),
            Some(resource) => {
                tracing::warn!(resource, "sandbox hit a resource limit but exited zero");
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Verifies that this host can apply the limits, so that a worker can
    /// refuse to start instead of failing every task it claims.
    ///
    /// # Errors
    /// `LaunchFailed` if the scope cannot be created or a limit is ignored.
    pub async fn probe(self) -> Result<(), HarnessError> {
        let dir = tempfile::tempdir()
            .map_err(|e| launch_err(format!("failed to create probe dir: {e}"), true))?;
        let report = dir.path().join("limits");
        let mut cmd = self.wrap(Command::new("/bin/true"), &report, "probe");
        let output = tokio::time::timeout(PROBE_TIMEOUT, cmd.output())
            .await
            .map_err(|_| launch_err("sandbox resource limit probe timed out", true))?
            .map_err(|e| launch_err(format!("failed to run systemd-run: {e}"), true))?;
        self.check(
            &report,
            output.status.code().unwrap_or(1),
            "",
            &String::from_utf8_lossy(&output.stderr),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::SandboxLimits;
    use factory_core::error::HarnessErrorKind;
    use std::num::{NonZeroU32, NonZeroU64};
    use tokio::process::Command;

    #[test]
    fn resource_limit_error_preserves_captured_output() {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("limits");
        std::fs::write(&report, "oom_kill 1\n").unwrap();
        let err = SandboxLimits::default()
            .check(&report, 137, "partial stdout", "killed: out of memory")
            .unwrap_err();
        assert!(matches!(
            err.kind,
            HarnessErrorKind::ResourceLimitExceeded { resource: "memory" }
        ));
        let output = err.output.as_deref().expect("output must be preserved");
        assert_eq!(output.stdout, "partial stdout");
        assert_eq!(output.stderr, "killed: out of memory");
        assert_eq!(output.exit_code, Some(137));
    }

    #[tokio::test]
    #[ignore = "requires a systemd user session with cgroup delegation"]
    async fn memory_and_process_exhaustion_are_contained() {
        let limits = SandboxLimits::Enforced {
            memory_max_bytes: NonZeroU64::new(64 << 20).unwrap(),
            pids_max: NonZeroU64::new(32).unwrap(),
            cpus: NonZeroU32::MIN,
        };
        limits.probe().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (script, expected) in [
            // `tail` must buffer a newline-free pipe. The input is bounded, so
            // a missing limit fails the test instead of exhausting the host.
            ("head -c 256M /dev/zero | tail >/dev/null", "memory"),
            (
                "i=0; while [ $i -lt 64 ]; do sleep 2 & i=$((i+1)); done",
                "process count",
            ),
        ] {
            let report = dir.path().join(expected);
            let mut inner = Command::new("/bin/sh");
            inner.args(["-c", script]);
            let out = limits.wrap(inner, &report, "test").output().await.unwrap();
            let code = out.status.code().unwrap_or(1);
            let err = limits.check(&report, code, "out", "err").unwrap_err();
            assert!(
                matches!(err.kind, HarnessErrorKind::ResourceLimitExceeded { resource } if resource == expected),
                "{err:?}"
            );
            let output = err.output.as_deref().expect("output must be preserved");
            assert_eq!(output.stdout, "out");
            assert_eq!(output.stderr, "err");
            assert_eq!(output.exit_code, Some(code));
        }
    }
}
