//! Issue #121: host names resolving into the worker's networks are refused
//! when git connects, and permitted connections go to the checked address.

use super::*;
use crate::git::{CheckoutPolicy, checkout_revision, publish_revision};
use factory_core::egress::parse_egress_allowlist;
use factory_core::ids::CommitSha;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Answers lookups from a script; the last entry repeats.
#[derive(Debug)]
struct Script(Mutex<VecDeque<Vec<IpAddr>>>);

fn script(answers: &[&[&str]]) -> Arc<Script> {
    Arc::new(Script(Mutex::new(
        answers
            .iter()
            .map(|ips| ips.iter().map(|ip| ip.parse().unwrap()).collect())
            .collect(),
    )))
}

#[async_trait]
impl HostResolver for Script {
    async fn resolve(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        let mut answers = self.0.lock().unwrap();
        let next = if answers.len() > 1 {
            answers.pop_front()
        } else {
            answers.front().cloned()
        };
        Ok(next.unwrap_or_default())
    }
}

fn guard(allowlist: &str, answers: &[&str]) -> RemoteGuard {
    RemoteGuard::with_resolver(
        parse_egress_allowlist(allowlist).unwrap(),
        script(&[answers]),
    )
}

fn any_commit() -> CommitSha {
    CommitSha::parse(&"a".repeat(40)).unwrap()
}

fn sh_git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A one-commit repository prepared for dumb-HTTP serving.
fn source_repo(dir: &Path) -> CommitSha {
    sh_git(dir, &["init", "-q", "-b", "main", "."]);
    sh_git(dir, &["config", "user.email", "a@b"]);
    sh_git(dir, &["config", "user.name", "t"]);
    sh_git(dir, &["commit", "-qm", "init", "--allow-empty"]);
    sh_git(dir, &["update-server-info"]);
    CommitSha::parse(sh_git(dir, &["rev-parse", "HEAD"]).trim()).unwrap()
}

#[tokio::test]
async fn names_resolving_to_internal_addresses_are_refused_without_connecting() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let tmp = tempfile::tempdir().unwrap();

    let answers: [&[&str]; 8] = [
        &["127.0.0.1"],
        &["::1"],
        &["10.0.0.7"],
        &["169.254.169.254"],
        &["::ffff:127.0.0.1"],
        &["::ffff:192.168.1.1"],
        &["93.184.216.34", "10.0.0.7"],
        &["fd00::1"],
    ];
    let urls = [
        format!("https://forge.test:{port}/o/r.git"),
        format!("ssh://git@forge.test:{port}/o/r.git"),
        "git@forge.test:o/r.git".to_owned(),
    ];
    for (i, ips) in answers.iter().enumerate() {
        for (j, url) in urls.iter().enumerate() {
            let dest = tmp.path().join(format!("{i}-{j}")).join("workspace");
            let err = checkout_revision(
                url,
                &any_commit(),
                None,
                &dest,
                None,
                &guard("", ips),
                &CheckoutPolicy::unbounded(),
            )
            .await
            .unwrap_err();
            assert!(!err.is_retryable(), "{url} {ips:?}: {err}");
            assert!(
                err.to_string().contains("non-public address"),
                "{url} {ips:?}: {err}"
            );
        }
    }
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[tokio::test]
async fn publish_resolves_again_and_refuses_a_rebound_name() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let sha = source_repo(&src);
    let ws = tmp.path().join("workspace");
    let url = src.to_string_lossy().into_owned();
    checkout_revision(
        &url,
        &sha,
        None,
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();

    for remote in ["https://forge.test/o/r.git", "git@forge.test:o/r.git"] {
        let err = publish_revision(
            &ws,
            remote,
            "refs/heads/factory/t",
            "msg",
            &factory_core::forge::CommitAuthor::default(),
            None,
            &guard("", &["192.168.0.10"]),
            None,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("non-public address"), "{err}");
    }

    // Each connection gets its own lookup: a public first answer does not
    // vouch for the next one.
    let rebinding =
        RemoteGuard::with_resolver(Vec::new(), script(&[&["93.184.216.34"], &["127.0.0.1"]]));
    let remote = Remote::parse("https://forge.test/o/r.git", None, &rebinding).unwrap();
    let first = remote.pin().await.unwrap();
    assert!(
        first
            .config
            .contains(&"http.curloptResolve=forge.test:443:93.184.216.34".to_owned()),
        "{first:?}"
    );
    assert!(matches!(remote.pin().await, Err(PinError::Refused(_))));
}

#[tokio::test]
async fn private_forges_need_an_allowlist_entry_for_their_port() {
    async fn allowed(url: &str, allowlist: &str, ip: &str) -> bool {
        let guard = guard(allowlist, &[ip]);
        Remote::parse(url, None, &guard)
            .unwrap()
            .pin()
            .await
            .is_ok()
    }
    let https = "https://forge.test/o/r.git";
    let ssh = "git@forge.test:o/r.git";

    assert!(allowed(https, "forge.test", "10.0.0.7").await);
    assert!(!allowed(ssh, "forge.test", "10.0.0.7").await);
    assert!(allowed(ssh, "forge.test:22", "10.0.0.7").await);
    assert!(!allowed(https, "forge.test:22", "10.0.0.7").await);
    assert!(!allowed(https, "other.test", "10.0.0.7").await);
    // The API leaves internal names and private literals to this guard.
    let internal = "https://git.corp.internal/o/r.git";
    assert!(allowed(internal, "git.corp.internal", "10.0.0.7").await);
    assert!(!allowed(internal, "", "10.0.0.7").await);
    for literal in ["https://10.0.0.7/o/r.git", "https://[fd00::1]/o/r.git"] {
        assert!(allowed(literal, "10.0.0.7,[fd00::1]", "10.0.0.7").await);
        assert!(!allowed(literal, "", "10.0.0.7").await);
    }
    // Never, even when listed: the shared address table
    // (`factory_core::egress::test_support`) drives this entry point too.
    for ip in factory_core::egress::test_support::ALWAYS_BLOCKED_IPS {
        assert!(!allowed(https, "forge.test", ip).await, "{ip}");
    }
    for ip in factory_core::egress::test_support::PRIVATE_IPS {
        assert!(!allowed(https, "", ip).await, "{ip}");
    }
    for ip in factory_core::egress::test_support::PUBLIC_IPS {
        assert!(allowed(https, "", ip).await, "{ip}");
    }
}

#[tokio::test]
async fn http_connects_to_the_checked_address() {
    use axum::extract::Request;
    use axum::http::StatusCode;

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let sha = source_repo(&src);
    let root = src.join(".git");
    #[expect(clippy::disallowed_methods, reason = "local test mock HTTP server")]
    let app = axum::Router::new().fallback(move |req: Request| async move {
        let path = req.uri().path().trim_start_matches("/repo/");
        std::fs::read(root.join(path)).map_err(|_| StatusCode::NOT_FOUND)
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // `.test` never resolves in DNS: the clone only works if git used the
    // address the guard handed it.
    let guard = RemoteGuard::unrestricted(script(&[&["127.0.0.1"]]));
    let ws = tmp.path().join("workspace");
    checkout_revision(
        &format!("http://Forge.Test.:{port}/repo"),
        &sha,
        None,
        &ws,
        None,
        &guard,
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ssh_connects_to_the_checked_address() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            // An unsupported protocol version makes ssh give up for good.
            let _sent = socket.write_all(b"SSH-1.0-test\r\n").await;
            let _read = socket.read(&mut [0; 256]).await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let guard = RemoteGuard::unrestricted(script(&[&["127.0.0.1"]]));
    checkout_revision(
        &format!("ssh://git@forge.test:{port}/o/r.git"),
        &any_commit(),
        None,
        &tmp.path().join("workspace"),
        None,
        &guard,
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap_err();
    assert!(hits.load(Ordering::SeqCst) >= 1);
}

/// SSH must not read the operator's ssh config, default identities, or
/// personal `known_hosts` (issues #295, #368): verify with OpenSSH's own
/// `-G` config dump and a live `-v` probe against a loopback listener.
#[tokio::test]
async fn ssh_pin_uses_no_user_config_or_default_identities() {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _sent = socket.write_all(b"SSH-1.0-test\r\n").await;
        let _read = socket.read(&mut [0; 256]).await;
    });

    let guard = RemoteGuard::unrestricted(script(&[&["127.0.0.1"]]));
    let pinned = Remote::parse(
        &format!("ssh://git@forge.test:{port}/o/r.git"),
        None,
        &guard,
    )
    .unwrap()
    .pin()
    .await
    .unwrap();
    let ssh_cmd = pinned
        .config
        .iter()
        .find_map(|c| c.strip_prefix("core.sshCommand="))
        .expect("ssh pin sets core.sshCommand");

    // 1. OpenSSH effective configuration (`ssh -G`): no default identity
    // files, no agent, and no personal `~/.ssh/known_hosts`.
    let dump = Command::new("sh")
        .arg("-c")
        .arg(format!("{ssh_cmd} -G git@forge.test"))
        .env_clear()
        .env("PATH", GIT_PATH)
        .env("HOME", "/dev/null")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(
        dump.status.success(),
        "ssh -G failed: {}",
        String::from_utf8_lossy(&dump.stderr)
    );
    let config = String::from_utf8_lossy(&dump.stdout);
    let identity_files: Vec<&str> = config
        .lines()
        .filter(|line| line.starts_with("identityfile "))
        .collect();
    assert_eq!(identity_files, vec!["identityfile none"], "{config}");
    let user_known_hosts: Vec<&str> = config
        .lines()
        .filter(|line| line.starts_with("userknownhostsfile "))
        .collect();
    assert_eq!(
        user_known_hosts,
        vec!["userknownhostsfile /dev/null"],
        "{config}"
    );
    assert!(
        config.lines().any(|l| l == "identitiesonly yes"),
        "{config}"
    );
    assert!(
        config.lines().any(|l| l == "identityagent none"),
        "{config}"
    );
    assert!(
        config.lines().any(|l| matches!(
            l,
            "stricthostkeychecking yes" | "stricthostkeychecking true"
        )),
        "{config}"
    );

    // 2. Live `ssh -v` probe against loopback: OpenSSH logs identity files
    // right after `Connection established.` (before protocol exchange).
    let probe = Command::new("sh")
        .arg("-c")
        .arg(format!("{ssh_cmd} -v -p {port} git@forge.test"))
        .env_clear()
        .env("PATH", GIT_PATH)
        .env("HOME", "/dev/null")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    server.await.unwrap();
    let stderr = String::from_utf8_lossy(&probe.stderr);
    assert!(
        stderr.contains("Connection established."),
        "ssh -v did not reach post-connect identity loading:\n{stderr}"
    );
    assert!(
        !stderr.to_ascii_lowercase().contains("identity file"),
        "ssh -v attempted to load default identity files:\n{stderr}"
    );
}

#[test]
fn urls_git_could_read_differently_are_rejected() {
    for url in [
        "http::http://127.0.0.1/r.git",
        "https::https://forge.test/r.git",
        "git://forge.test/r.git",
        "git+ssh://forge.test/r.git",
        "ftp://forge.test/r.git",
        "ssh://git@%31%32%37.0.0.1/r.git",
        "ssh://a%40evil.test@forge.test/r.git",
        "ssh://forge.test';id;'/r.git",
        "git@forge.test:x@[10.0.0.1]:r.git",
        "a@b@forge.test:r.git",
        "-oProxyCommand=id:r.git",
        "[forge.test:2222]:r.git",
    ] {
        assert!(classify(url).is_err(), "{url}");
    }
}

#[test]
fn remotes_are_classified_as_git_reads_them() {
    let endpoint = |url| classify(url).unwrap().1;
    for url in [
        "/srv/repos/r.git",
        "./a:b",
        "../r",
        "file:///srv/r.git",
        "repo",
    ] {
        assert_eq!(endpoint(url), Endpoint::Local, "{url}");
    }
    let ssh = |host: &str, port| Endpoint::Ssh {
        host: host.to_owned(),
        port,
    };
    assert_eq!(endpoint("myhost:r.git"), ssh("myhost", None));
    assert_eq!(endpoint("git@[fd00::1]:r.git"), ssh("fd00::1", None));
    assert_eq!(
        endpoint("SSH://git@Forge.Test:2222/r.git"),
        ssh("forge.test", Some(2222))
    );
    // Numeric forms reach the network check in canonical form.
    assert_eq!(
        endpoint("https://2130706433/r.git"),
        Endpoint::Http {
            tls: true,
            host: "127.0.0.1".to_owned(),
            port: 443
        }
    );
}
