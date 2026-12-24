//! Real `bwrap` runs. The ignored ones need unprivileged user namespaces and a
//! systemd user session, so that the filter is also proven to survive the
//! limits wrapper:
//! `cargo test -p factory-harness hardening -- --ignored`.

use super::{SandboxHardening, attach_fd};
use crate::bwrap::command::{apply_base_bwrap_mounts, apply_sandbox_base_args};
use crate::bwrap::limits::SandboxLimits;
use factory_core::error::HarnessErrorKind;
use nix::libc;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use tokio::process::Command;

const BWRAP: &str = "/usr/bin/bwrap";

/// Runs `script` in a hardened sandbox, the way the runner spawns one.
/// `filter` replaces the real seccomp filter.
async fn sandboxed(binds: &[(&Path, &str)], script: &str, filter: Option<&[u8]>) -> Output {
    let report = tempfile::tempdir().unwrap();
    let limits = SandboxLimits::default();
    let mut cmd = Command::new(BWRAP);
    apply_base_bwrap_mounts(&mut cmd);
    cmd.args(["--dir", "/workspace", "--unshare-net"]);
    for (src, dst) in binds {
        cmd.arg("--ro-bind").arg(src).arg(dst);
    }
    apply_sandbox_base_args(
        &mut cmd,
        "/opt/rust/bin:/opt/node/bin:/usr/bin:/bin",
        &[],
        SandboxHardening::Enforced,
    );
    cmd.args(["--", "/bin/sh", "-euc", script])
        .stdin(Stdio::null());
    let mut cmd = limits.wrap(cmd, &report.path().join("limits"), "test");
    match filter {
        Some(filter) => attach_fd(&mut cmd, filter).unwrap(),
        None => SandboxHardening::Enforced.attach_filter(&mut cmd).unwrap(),
    }
    cmd.output().await.unwrap()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn host_stdout(program: &str, args: &[&str]) -> PathBuf {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{program} {args:?}");
    PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
}

#[tokio::test]
async fn probe_fails_closed_when_the_sandbox_cannot_be_hardened() {
    let err = SandboxHardening::Enforced
        .probe(Path::new("/bin/false"), SandboxLimits::Disabled)
        .await
        .unwrap_err();
    assert!(
        matches!(err.kind, HarnessErrorKind::LaunchFailed { .. }),
        "{err:?}"
    );
}

#[tokio::test]
#[ignore = "requires bwrap and a systemd user session"]
async fn probe_succeeds_through_the_limits_wrapper() {
    SandboxHardening::Enforced
        .probe(Path::new(BWRAP), SandboxLimits::default())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires bwrap, a systemd user session and python3"]
async fn denied_syscalls_fail_with_the_expected_errno() {
    // Every `expect` below succeeds, or fails with another errno, when run
    // unprivileged outside the filter; `args` are otherwise harmless.
    let script = format!(
        r#"
if unshare --user true; then exit 1; fi
if unshare --user --map-root-user --mount true; then exit 1; fi
python3 - <<'PY'
import ctypes, errno, os, signal, socket
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
NEWUSER = {newuser}
buf = ctypes.create_string_buffer(256)

def expect(name, want, nr, *args):
    ctypes.set_errno(0)
    res = libc.syscall(ctypes.c_long(nr), *args)
    if res == 0 and name.startswith("clone"):
        os._exit(0)
    got = errno.errorcode.get(ctypes.get_errno(), "ok")
    assert res == -1 and got == want, f"{{name}}: {{res}} {{got}}, want {{want}}"

expect("unshare", "EPERM", {unshare}, NEWUSER)
expect("clone", "EPERM", {clone}, NEWUSER | signal.SIGCHLD, None, None, None, None)
expect("clone3", "ENOSYS", {clone3}, buf, 88)
expect("setns", "EPERM", {setns}, -1, 0)
expect("mount", "EPERM", {mount}, b"none", b"/tmp", b"tmpfs", 0, None)
expect("keyctl", "EPERM", {keyctl}, 0, -3, 0)
expect("bpf", "EPERM", {bpf}, 0, buf, 8)
expect("perf_event_open", "EPERM", {perf}, buf, 0, -1, -1, 0)
expect("userfaultfd", "EPERM", {uffd}, 1)
expect("io_uring_setup", "ENOSYS", {uring}, 4, buf)
expect("process_vm_readv", "EPERM", {readv}, os.getpid(), None, 0, None, 0, 0)
for family in (socket.AF_ALG, socket.AF_VSOCK):
    try:
        socket.socket(family, socket.SOCK_SEQPACKET if family == socket.AF_ALG else socket.SOCK_STREAM)
    except PermissionError:
        continue
    raise AssertionError(f"socket family {{family}} allowed")
socket.socket(socket.AF_UNIX).close()
PY
"#,
        newuser = libc::CLONE_NEWUSER,
        unshare = libc::SYS_unshare,
        clone = libc::SYS_clone,
        clone3 = libc::SYS_clone3,
        setns = libc::SYS_setns,
        mount = libc::SYS_mount,
        keyctl = libc::SYS_keyctl,
        bpf = libc::SYS_bpf,
        perf = libc::SYS_perf_event_open,
        uffd = libc::SYS_userfaultfd,
        uring = libc::SYS_io_uring_setup,
        readv = libc::SYS_process_vm_readv,
    );
    assert_success(&sandboxed(&[], &script, None).await);
}

/// `--disable-userns` holds on its own, with the filter swapped for allow-all.
#[tokio::test]
#[ignore = "requires bwrap and a systemd user session"]
async fn nested_user_namespaces_are_disabled_without_the_filter() {
    // One instruction: `ret SECCOMP_RET_ALLOW`.
    let mut allow_all = [0u8; 8];
    allow_all[..2].copy_from_slice(&6u16.to_ne_bytes());
    allow_all[4..].copy_from_slice(&libc::SECCOMP_RET_ALLOW.to_ne_bytes());
    let out = sandboxed(&[], "unshare --user true", Some(&allow_all)).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "nested userns created");
    assert!(stderr.contains("unshare failed"), "{stderr}");
}

#[tokio::test]
#[ignore = "requires bwrap, a systemd user session, cargo, node and python3"]
async fn rust_node_and_python_toolchains_still_work() {
    let rust = host_stdout("rustc", &["--print", "sysroot"]);
    let node = host_stdout("node", &["-p", "process.execPath"]);
    let node = node.parent().and_then(Path::parent).unwrap();
    // Debian's `cc` is a symlink through `/etc/alternatives`, which the
    // sandbox does not mount.
    let script = r#"
export RUSTFLAGS='-C linker=gcc'
mkdir -p /tmp/rs/src && cd /tmp/rs
printf '[package]\nname="p"\nversion="0.1.0"\nedition="2024"\n' > Cargo.toml
printf 'fn main() {}\n' > build.rs
cat > src/main.rs <<'RS'
fn main() {
    let n = std::thread::spawn(|| 40).join().unwrap() + 2;
    let out = std::process::Command::new("echo").arg(n.to_string()).output().unwrap();
    assert_eq!(out.stdout, b"42\n");
}
#[test]
fn runs() { main() }
RS
cargo test --quiet --offline
cargo run --quiet --offline

node - <<'JS'
const { execFileSync, spawn } = require("node:child_process");
const { Worker } = require("node:worker_threads");
const fs = require("node:fs/promises");
(async () => {
  await fs.writeFile("/tmp/a.js", "process.stdout.write('ok')");
  if (execFileSync(process.execPath, ["/tmp/a.js"]).toString() !== "ok") throw new Error("exec");
  await new Promise((ok, fail) => spawn("true").on("error", fail).on("exit", ok));
  await new Promise((ok, fail) => new Worker("1", { eval: true }).on("error", fail).on("exit", ok));
})().catch((e) => { console.error(e); process.exit(1); });
JS

python3 - <<'PY'
import concurrent.futures, multiprocessing, subprocess
assert subprocess.check_output(["echo", "ok"]) == b"ok\n"
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    assert sum(pool.map(int, "123")) == 6
with multiprocessing.get_context("fork").Pool(2) as pool:
    assert pool.map(abs, [-1, -2]) == [1, 2]
PY
"#;
    let binds = [(rust.as_path(), "/opt/rust"), (node, "/opt/node")];
    assert_success(&sandboxed(&binds, script, None).await);
}
