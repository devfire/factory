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
//! Lifecycle: bwrap keeps its own init as PID 1 of the sandbox PID
//! namespace (`--as-pid-1` is not passed) and this process is its child.
//! Orphaned descendants reparent to that init, which reaps them, and the
//! namespace dies with it. This process therefore only looks after the
//! command it started:
//!
//! * Signals are forwarded to the wrapped command's process group.
//! * When the wrapped command exits, the rest of its process group is
//!   killed and we exit promptly, never waiting on accept/forward threads
//!   or lingering tunnels. A command killed by a signal makes us die by
//!   the same signal, so the outer `wait` status reports the signal
//!   instead of a fabricated exit code; a terminating signal that was
//!   forwarded to the command is likewise re-raised once it has exited.

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use signal_hook::consts::{SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};
use signal_hook::iterator::Signals;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio, exit};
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

    // Install signal handlers *before* spawning the child, so that neither
    // its `SIGCHLD` nor a signal to forward can be missed.
    let mut signals = Signals::new([SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2])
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
    let mut child = Command::new(program)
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
    let child_group = Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX));

    // Block until a signal arrives: `SIGCHLD` means the wrapped command may
    // have exited, anything else is forwarded to its process group.
    let mut child_status: Option<ExitStatus> = None;
    let mut forwarded_terminating: Option<i32> = None;
    for signo in signals.forever() {
        if signo == SIGCHLD {
            match child.try_wait() {
                // Stopped or continued, not exited.
                Ok(None) => continue,
                Ok(status) => child_status = status,
                Err(e) => eprintln!("factory-netbridge: failed to wait for {program}: {e}"),
            }
            break;
        }
        let Ok(signal) = Signal::try_from(signo) else {
            continue;
        };
        // On failure the group is already gone and its `SIGCHLD` is pending.
        if killpg(child_group, signal).is_ok()
            && matches!(signo, SIGTERM | SIGINT | SIGHUP | SIGQUIT)
        {
            forwarded_terminating = Some(signo);
        }
    }

    // Nothing in the task's process group may outlive the wrapped command.
    // An error means that the group is already gone.
    match killpg(child_group, Signal::SIGKILL) {
        Ok(()) | Err(_) => {}
    }

    // Exit exactly as the wrapped command did.
    if let Some(signo) = forwarded_terminating.or(child_status.and_then(|s| s.signal())) {
        die_by_signal(signo);
    }
    exit(child_status.and_then(|s| s.code()).unwrap_or(1))
}

/// Dies by signal `signo`, exactly as if no handler had ever been installed.
/// If that fails, falls back to the shell convention `128 + signo`, so the
/// death is never reported as success.
fn die_by_signal(signo: i32) -> ! {
    drop(signal_hook::low_level::emulate_default_handler(signo));
    exit(128 + signo)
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
