//! Lifecycle tests for the `factory-netbridge` binary (run directly on
//! the host; PID-1-namespace behaviour additionally exercised under
//! `bwrap --unshare-pid` in manual verification). Covers exit-code and
//! signal propagation, signal forwarding, prompt exit, and cleanup of
//! the wrapped command's process group.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    // Distinct port per bridge in this test process: probing `:0` and
    // releasing races other parallel tests grabbing the same port (the
    // connect then lands on a *different* test's bridge). A pid-derived
    // base plus an atomic counter keeps parallel tests apart.
    static NEXT_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let offset = NEXT_PORT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let port = 42_000 + (std::process::id() % 64) * 16 + u32::from(offset) * 7;
    u16::try_from(port).unwrap_or(43_210)
}

fn spawn_bridge(socket: &std::path::Path, command: &[&str]) -> (Child, u16) {
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_factory-netbridge"))
        .arg("--socket")
        .arg(socket)
        .arg("--port")
        .arg(port.to_string())
        .arg("--")
        .args(command)
        .spawn()
        .unwrap_or_else(|e| panic!("spawn netbridge: {e}"));
    (child, port)
}

fn wait_timeout(child: &mut Child, timeout: Duration) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap_or_else(|e| panic!("try_wait: {e}")) {
            return status;
        }
        assert!(
            start.elapsed() <= timeout,
            "netbridge did not exit within {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn exit_code_is_propagated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut bridge, _port) = spawn_bridge(&dir.path().join("proxy.sock"), &["sh", "-c", "exit 7"]);
    let status = wait_timeout(&mut bridge, Duration::from_secs(5));
    assert_eq!(status.code(), Some(7));
}

#[test]
fn connection_is_forwarded_to_unix_socket() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket_path = dir.path().join("proxy.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind unix");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).expect("read ping");
            stream.write_all(b"pong").expect("write pong");
        }
    });
    let (mut bridge, port) = spawn_bridge(&socket_path, &["sleep", "2"]);
    // Retry briefly: the bridge binds its port before spawning `sleep`,
    // but the test races its startup.
    let mut conn = {
        let start = Instant::now();
        loop {
            match std::net::TcpStream::connect(format!("127.0.0.1:{port}")) {
                Ok(stream) => break stream,
                Err(e) => {
                    assert!(start.elapsed() <= Duration::from_secs(2), "connect: {e}");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    };
    conn.write_all(b"ping").expect("write ping");
    let mut out = [0u8; 4];
    conn.read_exact(&mut out).expect("read pong");
    assert_eq!(&out, b"pong");
    bridge.kill().expect("kill bridge");
    let wait_result = bridge.wait();
    drop(wait_result);
}

#[cfg(unix)]
#[test]
fn child_signal_death_is_reported_as_signal() {
    use std::os::unix::process::ExitStatusExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut bridge, _port) =
        spawn_bridge(&dir.path().join("proxy.sock"), &["sh", "-c", "kill -TERM $$"]);
    let status = wait_timeout(&mut bridge, Duration::from_secs(5));
    assert_eq!(
        status.signal(),
        Some(15),
        "bridge must die by the child's signal, got {status}"
    );
}

#[cfg(unix)]
#[test]
fn sigterm_is_forwarded_and_bridge_dies_by_it() {
    use std::os::unix::process::ExitStatusExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut bridge, _port) = spawn_bridge(&dir.path().join("proxy.sock"), &["sleep", "30"]);
    // Give the bridge time to install its handlers and spawn the child.
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    Command::new("kill")
        .args(["-TERM", &bridge.id().to_string()])
        .status()
        .expect("send SIGTERM");
    let status = wait_timeout(&mut bridge, Duration::from_secs(5));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "bridge must exit promptly on SIGTERM, not wait out the child"
    );
    assert_eq!(status.signal(), Some(15), "got {status}");
}

#[test]
fn exit_is_prompt_and_process_group_is_cleaned_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!("sleep 30 & echo $! > {}; exit 3", pid_file.display());
    let start = Instant::now();
    let (mut bridge, _port) = spawn_bridge(&dir.path().join("proxy.sock"), &["sh", "-c", &script]);
    let status = wait_timeout(&mut bridge, Duration::from_secs(5));
    assert_eq!(status.code(), Some(3));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "bridge must not wait for lingering group members"
    );
    let grandchild: i32 = std::fs::read_to_string(&pid_file)
        .expect("pid file")
        .trim()
        .parse()
        .expect("grandchild pid");
    // The lingering `sleep` shares the wrapped command's process group:
    // bridge exit must have killed it (namespace teardown emulation).
    let deadline = Instant::now() + Duration::from_secs(2);
    while std::path::Path::new(&format!("/proc/{grandchild}")).exists() {
        assert!(Instant::now() <= deadline, "grandchild {grandchild} survived bridge exit");
        std::thread::sleep(Duration::from_millis(10));
    }
}
