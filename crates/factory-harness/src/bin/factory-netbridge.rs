//! Sandbox-side network bridge, executed inside the bubblewrap net
//! namespace as the sandboxed command's parent.
//!
//! The sandbox has no external network (`--unshare-net`): its loopback port
//! is forwarded, connection by connection, over the per-task Unix socket
//! bind-mounted into the sandbox, to the host credential proxy. The proxy
//! alone decides what is reachable (provider routes + egress allowlist).
//! This binary is a dumb byte pipe: no policy, no credentials, diagnostics
//! only on stderr (stdout belongs to the wrapped command).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};
use std::thread;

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
    let accept_socket = socket_path.clone();
    // Accept loop lives until the wrapped command exits and we exit with it.
    thread::spawn(move || {
        for incoming in listener.incoming() {
            match incoming {
                Ok(client) => {
                    let upstream_path = accept_socket.clone();
                    thread::spawn(move || forward(client, &upstream_path));
                }
                Err(e) => {
                    eprintln!("factory-netbridge: accept failed: {e}");
                    break;
                }
            }
        }
    });

    match Command::new(program)
        .args(rest)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("factory-netbridge: failed to run {program}: {e}");
            exit(1);
        }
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
                socket = Some(args.get(i).map(PathBuf::from).ok_or("missing --socket value")?);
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
                    (Some(s), Some(p)) => Ok((s, p, args[i + 1..].to_vec())),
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
    let (Ok(client_reader), Ok(upstream_reader)) =
        (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let to_upstream = thread::spawn(move || {
        let mut upstream = upstream;
        copy(client_reader, &mut upstream);
        let _ = upstream.shutdown(Shutdown::Write);
    });
    let to_client = thread::spawn(move || {
        let mut client = client;
        copy(upstream_reader, &mut client);
        let _ = client.shutdown(Shutdown::Write);
    });
    let _ = to_upstream.join();
    let _ = to_client.join();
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
