//! Sandbox-side network bridge, executed inside the bubblewrap net
//! namespace as the sandboxed command's parent.
//!
//! The sandbox has no external network (`--unshare-net`): its loopback port
//! is forwarded, connection by connection, over the per-task Unix socket
//! bind-mounted into the sandbox, to the host credential proxy. The proxy
//! alone decides what is reachable (provider routes + egress allowlist).
//! This binary is a dumb byte pipe: no policy, no credentials, diagnostics
//! only on stderr (stdout belongs to the wrapped command).
//!
//! Lifecycle: inside `--unshare-pid` this process is PID 1 of the sandbox
//! PID namespace, which changes three things versus a normal parent:
//!
//! * Signals: the kernel only delivers signals to a namespace init that
//!   has a handler installed for them (SIGKILL/SIGSTOP excepted), so
//!   without handlers SIGTERM/SIGINT would be silently ignored and the
//!   task would hang until the harness deadline. We register handlers and
//!   forward every signal to the wrapped command's process group.
//! * Reaping: orphaned descendants reparent to PID 1. A plain
//!   `Command::status()` reaps only the direct child, so grandchildren
//!   would pile up as zombies; the main loop below reaps *any* child with
//!   `waitpid(-1)` and records the wrapped command's status from it.
//! * Exit: when the wrapped command exits we exit promptly with it —
//!   the process group is killed (emulating namespace teardown, which
//!   kills everything when PID 1 dies) and reaped on a bounded loop,
//!   never waiting on accept/forward threads or lingering tunnels. A
//!   command killed by a signal makes us die by the same signal (after
//!   restoring the default disposition), so the outer `wait` status
//!   reports the signal instead of a fabricated exit code; a terminating
//!   signal that was forwarded to the child is likewise re-raised once
//!   the child is reaped.

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill, killpg};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};
use signal_hook::iterator::Signals;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

/// Maximum simultaneously forwarded connections. Each connection costs
/// two threads and two sockets inside the sandbox, plus one connection
/// slot on the host proxy (which enforces its own per-task cap of the
/// same order); excess connects are refused, never queued unboundedly.
const MAX_FORWARDED_CONNECTIONS: usize = 32;

#[allow(clippy::too_many_lines)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (socket_path, port, command) = parse_args(&args).unwrap_or_else(|message| {
        eprintln!("factory-netbridge: {message}");
        exit(2);
    });
    let Some((program, rest)) = command.split_first() else {
        eprintln!("factory-netbridge: no command after --");
        exit(2);
    };

    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("factory-netbridge: failed to bind 127.0.0.1:{port}: {e}");
        exit(1);
    });

    // Install signal handlers *before* spawning the child: as namespace
    // PID 1, signals without a handler are ignored by the kernel, so this
    // registration is what makes SIGTERM & friends deliverable at all.
    let mut signals = Signals::new([SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2])
        .unwrap_or_else(|e| {
            eprintln!("factory-netbridge: failed to install signal handlers: {e}");
            exit(1);
        });

    let accept_socket = socket_path.clone();
    let active_connections = Arc::new(AtomicUsize::new(0));
    let accept_counter = Arc::clone(&active_connections);
    // Accept loop lives until the wrapped command exits and we exit with it.
    // `Builder::spawn` (not panicking `thread::spawn`): under sandbox
    // `RLIMIT_NPROC` pressure a failed spawn is logged/refused, not a panic.
    let accept_spawn = thread::Builder::new()
        .name("factory-netbridge-accept".to_owned())
        .spawn(move || {
            let mut backoff = Duration::from_millis(5);
            for incoming in listener.incoming() {
                match incoming {
                    Ok(client) => {
                        backoff = Duration::from_millis(5);
                        if accept_counter.fetch_add(1, Ordering::SeqCst)
                            >= MAX_FORWARDED_CONNECTIONS
                        {
                            accept_counter.fetch_sub(1, Ordering::SeqCst);
                            drop(client);
                            continue;
                        }
                        let permit = ConnectionPermit(Arc::clone(&accept_counter));
                        let upstream_path = accept_socket.clone();
                        if thread::Builder::new()
                            .name("factory-netbridge-forward".to_owned())
                            .spawn(move || {
                                let _permit = permit;
                                forward(client, &upstream_path);
                            })
                            .is_err()
                        {
                            eprintln!(
                                "factory-netbridge: failed to spawn forward thread (thread limit?); dropping connection"
                            );
                            // `permit` was moved into the failed spawn and
                            // dropped with it, releasing the slot.
                        }
                    }
                    Err(e) if matches!(e.raw_os_error(), Some(24 | 23 | 103 | 11)) => {
                        // Transient (EMFILE/ENFILE/ECONNABORTED/EAGAIN):
                        // back off instead of spinning, and never kill the
                        // accept loop on ENFILE.
                        eprintln!(
                            "factory-netbridge: accept transient error: {e} (backing off)"
                        );
                        thread::sleep(backoff);
                        backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
                    }
                    Err(e) => {
                        eprintln!("factory-netbridge: accept failed: {e}");
                        break;
                    }
                }
            }
        });
    if accept_spawn.is_err() {
        eprintln!("factory-netbridge: failed to spawn accept thread (thread limit?)");
        exit(1);
    }

    // The wrapped command leads its own process group so signals can be
    // forwarded to the whole task (command + its children) without ever
    // signalling ourselves.
    let child = Command::new(program)
        .args(rest)
        .process_group(0)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| {
            eprintln!("factory-netbridge: failed to run {program}: {e}");
            exit(1);
        });
    let child_pid = Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX));

    // Main loop: reap any child (the wrapped command, plus orphans
    // reparented to us as PID 1) and forward pending signals, until the
    // wrapped command's exit status is known. `child` is never waited on
    // through std — the raw `waitpid(-1)` below is the only reaper, which
    // is what keeps grandchildren from accumulating as zombies.
    let mut child_status: Option<WaitStatus> = None;
    let mut forwarded_terminating: Option<Signal> = None;
    while child_status.is_none() {
        reap_children(child_pid, &mut child_status);
        if child_status.is_some() {
            break;
        }
        for signo in signals.pending() {
            let Ok(signal) = Signal::try_from(signo) else {
                continue;
            };
            if killpg(child_pid, signal).is_err() {
                // Group already gone; the reap above/below collects it.
                continue;
            }
            if matches!(
                signal,
                Signal::SIGTERM | Signal::SIGINT | Signal::SIGHUP | Signal::SIGQUIT
            ) {
                forwarded_terminating = Some(signal);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    drop(child);

    // Namespace-teardown emulation: PID 1 exiting kills the namespace
    // anyway, so nothing in the task's process group may outlive us.
    // Kill whatever remains and reap on a bounded loop — prompt, never
    // gated on accept/forward threads or open tunnels.
    // The process group may already be gone; the bounded reap below collects any remains.
    match killpg(child_pid, Signal::SIGKILL) {
        Ok(()) | Err(_) => {}
    }
    for _ in 0..100 {
        let mut ignored: Option<WaitStatus> = None;
        if reap_children(child_pid, &mut ignored) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    // Exit exactly as the wrapped command did. Death-by-signal is
    // reported by dying of the same signal ourselves once the default
    // disposition is restored (dropping `signals` unregisters the
    // handlers); if that kill somehow fails, fall back to the shell
    // convention 128+signo so the death is never reported as success.
    if let Some(signal) = forwarded_terminating {
        die_by_signal(signals, signal);
    }
    match child_status {
        Some(WaitStatus::Exited(_, code)) => exit(code),
        Some(WaitStatus::Signaled(_, signal, _)) => die_by_signal(signals, signal),
        _ => exit(1),
    }
}

/// Reaps every already-exited child (wrapped command and reparented
/// orphans alike). Records the wrapped command's status in
/// `child_status`. Returns true when no children remain at all.
fn reap_children(child_pid: Pid, child_status: &mut Option<WaitStatus>) -> bool {
    loop {
        match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => return false,
            Ok(status) => {
                if let WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _, _) = status
                    && pid == child_pid
                {
                    *child_status = Some(status);
                }
            }
            Err(Errno::ECHILD) => return true,
            Err(Errno::EINTR) => {}
            Err(_) => return false,
        }
    }
}

/// Dies by `signal`, exactly as if no handler had ever been installed:
/// `emulate_default_handler` restores the default disposition and
/// re-raises (simply dropping `signals` is not enough — the registry
/// keeps the disposition until emulation/reset). Fallbacks (self-kill,
/// then the 128+signo shell convention) only run if emulation fails, so
/// the death is never reported as success.
fn die_by_signal(signals: Signals, signal: Signal) -> ! {
    drop(signals);
    drop(signal_hook::low_level::emulate_default_handler(
        signal as i32,
    ));
    // A self-kill with SIG_DFL does not re-terminate a Linux PID 1 (the
    // kernel ignores unhandled signals for init), so the emulation above
    // is what actually delivers the disposition in that case.
    // If self-kill fails, the `128 + signo` exit below still reports the death as a signal failure.
    if kill(Pid::this(), signal).is_err() {
        eprintln!("factory-netbridge: failed to re-raise signal {signal}");
    }
    exit(128 + signal as i32)
}

/// RAII slot for one forwarded connection (see accept loop).
struct ConnectionPermit(Arc<AtomicUsize>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Parses `--socket <path> --port <n> -- <argv...>` (flags in any order).
fn parse_args(args: &[String]) -> Result<(PathBuf, u16, Vec<String>), String> {
    let mut socket: Option<PathBuf> = None;
    let mut port: Option<u16> = None;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--socket" => {
                i += 1;
                socket = Some(
                    args.get(i)
                        .map(PathBuf::from)
                        .ok_or("missing --socket value")?,
                );
            }
            "--port" => {
                i += 1;
                port = Some(
                    args.get(i)
                        .and_then(|p| p.parse::<u16>().ok())
                        .filter(|&p| p != 0)
                        .ok_or("invalid --port value")?,
                );
            }
            "--" => {
                return match (socket, port) {
                    (Some(s), Some(p)) => Ok((s, p, args.get(i + 1..).unwrap_or(&[]).to_vec())),
                    _ => Err("missing --socket or --port".to_owned()),
                };
            }
            other => return Err(format!("unexpected argument {other:?}")),
        }
        i += 1;
    }
    Err("missing -- delimiter before command".to_owned())
}

/// Pipes one loopback TCP connection to the host proxy Unix socket and back.
fn forward(client: TcpStream, socket_path: &Path) {
    let upstream = match UnixStream::connect(socket_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("factory-netbridge: failed to connect proxy socket: {e}");
            return;
        }
    };
    let (Ok(client_reader), Ok(upstream_reader)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    // `Builder::spawn`: a thread-limit failure drops this connection
    // instead of panicking the bridge.
    let to_upstream = thread::Builder::new()
        .name("factory-netbridge-up".to_owned())
        .spawn(move || {
            let mut upstream = upstream;
            copy(client_reader, &mut upstream);
            // Peer may already have closed; failing to half-close does not affect the copied bytes.
            let shutdown_result = upstream.shutdown(Shutdown::Write);
            drop(shutdown_result);
        });
    let to_client = thread::Builder::new()
        .name("factory-netbridge-down".to_owned())
        .spawn(move || {
            let mut client = client;
            copy(upstream_reader, &mut client);
            // Peer may already have closed; failing to half-close does not affect the copied bytes.
            let shutdown_result = client.shutdown(Shutdown::Write);
            drop(shutdown_result);
        });
    let (Ok(to_upstream), Ok(to_client)) = (to_upstream, to_client) else {
        eprintln!("factory-netbridge: failed to spawn forward threads (thread limit?)");
        return;
    };
    // Forwarding threads only exit on EOF/error and have no result to propagate.
    let upstream_join = to_upstream.join();
    drop(upstream_join);
    let client_join = to_client.join();
    drop(client_join);
}

fn copy(mut read: impl Read, write: &mut impl Write) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match read.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else { break };
                if write.write_all(chunk).is_err() {
                    break;
                }
            }
        }
    }
}
