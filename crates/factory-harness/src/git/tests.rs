use super::*;
use std::path::Path;
use std::sync::Arc;

/// `env_clear` must not leave curl free to read the operator's `~/.netrc`
/// (issue #295): the child's home is pinned. (OpenSSH ignores `$HOME` and
/// is isolated via `core.sshCommand` in `remote.rs`.)
#[test]
fn git_child_home_cannot_supply_credentials() {
    let cmd = git_command(None, &["ls-remote"], None);
    // `tokio::Command` exposes no env getter; its `Debug` (the wrapped
    // `std::Command`) prints the configured env.
    let debug = format!("{cmd:?}");
    assert!(debug.contains("HOME=\"/dev/null\""), "{debug}");
}

/// Allows the loopback servers used below.
fn local_http() -> RemoteGuard {
    RemoteGuard::unrestricted(Arc::new(SystemResolver))
}

#[tokio::test]
async fn brokered_auth_restricts_git_to_https_only() {
    use factory_core::forge::ForgeToken;

    let canary = "canary-broker-token-xyz";
    let auth =
        crate::forge::GitAuth::installation("github.com", ForgeToken::new(canary.to_owned()));
    let guard = local_http();
    let remote = Remote::parse("http://127.0.0.1:1/org/repo.git", Some(&auth), &guard).unwrap();
    let err = transport::run_git_retrying(None, &["ls-remote", remote.url()], &remote)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains(canary), "{msg}");
    assert!(
        msg.contains("protocol 'http' is not supported") || msg.contains("not allowed"),
        "expected git to block non-https transport when brokered auth is active: {msg}"
    );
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

fn commit(rev_parse_output: &str) -> CommitSha {
    CommitSha::parse(rev_parse_output.trim()).unwrap()
}

#[tokio::test]
async fn moved_ref_cannot_change_the_checked_out_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    sh_git(&src, &["commit", "-qm", "approved", "--allow-empty"]);
    let approved = commit(&sh_git(&src, &["rev-parse", "HEAD"]));
    sh_git(&src, &["commit", "-qm", "later", "--allow-empty"]);
    let url = src.to_string_lossy().into_owned();

    let ws = tmp.path().join("a").join("workspace");
    checkout_revision(
        &url,
        &approved,
        Some("refs/heads/main"),
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();
    assert_eq!(
        commit(&sh_git(
            &ws.join("."),
            &["--git-dir", "../.factory-git", "rev-parse", "HEAD"]
        )),
        approved
    );

    let ws = tmp.path().join("b").join("workspace");
    let unknown = commit(&"0".repeat(40));
    checkout_revision(
        &url,
        &unknown,
        Some("refs/heads/main"),
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap_err();
}

#[tokio::test]
async fn tampered_worktree_git_cannot_hijack_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    std::fs::write(src.join("f.txt"), "hi").unwrap();
    sh_git(&src, &["add", "."]);
    sh_git(&src, &["commit", "-qm", "init"]);
    let sha = sh_git(&src, &["rev-parse", "HEAD"]);
    let url = src.to_string_lossy().into_owned();
    let ws = tmp.path().join("workspace");
    // SHA checkout (regression: no `--` before the revision).
    checkout_revision(
        &url,
        &commit(&sha),
        None,
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();
    assert!(host_git_dir(&ws).join("config").is_file());
    // Sandbox plants a malicious `.git` dir + FIFO config; host git
    // must ignore it entirely (pinned host git dir, explicit URL).
    let marker = tmp.path().join("pwned");
    std::fs::remove_file(ws.join(".git")).unwrap();
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::process::Command::new("mkfifo")
        .arg(ws.join(".git/config"))
        .status()
        .unwrap();
    let sha2 = publish_revision(
        &ws,
        &url,
        "refs/heads/factory/test",
        "msg",
        &factory_core::forge::CommitAuthor::default(),
        None,
        &RemoteGuard::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(sha2.as_str(), sha.trim());
    assert!(!marker.exists());
    assert_eq!(
        sh_git(&src, &["rev-parse", "refs/heads/factory/test"]).trim(),
        sha2.as_str()
    );
}

#[tokio::test]
async fn publish_refuses_populated_gitlink_without_running_its_config() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    sh_git(&src, &["commit", "-qm", "init", "--allow-empty"]);
    let base = sh_git(&src, &["rev-parse", "HEAD"]);
    let gitlink = format!("160000,{},nested", base.trim());
    sh_git(&src, &["update-index", "--add", "--cacheinfo", &gitlink]);
    sh_git(&src, &["commit", "-qm", "gitlink"]);
    let sha = sh_git(&src, &["rev-parse", "HEAD"]);
    let url = src.to_string_lossy().into_owned();
    let ws = tmp.path().join("workspace");
    checkout_revision(
        &url,
        &commit(&sha),
        None,
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();

    // Sandbox populates the gitlink with a repo whose filter runs a command.
    let nested = ws.join("nested");
    let marker = tmp.path().join("pwned");
    sh_git(&nested, &["init", "-q", "."]);
    sh_git(&nested, &["config", "user.email", "a@b"]);
    sh_git(&nested, &["config", "user.name", "t"]);
    std::fs::write(nested.join("f"), "a").unwrap();
    sh_git(&nested, &["add", "f"]);
    sh_git(&nested, &["commit", "-qm", "n"]);
    let filter = format!("touch '{}'; cat", marker.display());
    sh_git(&nested, &["config", "filter.x.clean", &filter]);
    std::fs::write(nested.join(".git/info/attributes"), "f filter=x").unwrap();
    std::fs::write(nested.join("f"), "b").unwrap();

    let res = publish_revision(
        &ws,
        &url,
        "refs/heads/factory/test",
        "msg",
        &factory_core::forge::CommitAuthor::default(),
        None,
        &RemoteGuard::default(),
        None,
    )
    .await;
    assert!(!marker.exists(), "nested repository config was executed");
    let err = res.unwrap_err().to_string();
    assert!(err.contains("nested git repository"), "{err}");
}

#[tokio::test]
async fn transient_clone_failure_is_retried_but_permanent_ones_are_not() {
    use axum::extract::Request;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    sh_git(&src, &["commit", "-qm", "init", "--allow-empty"]);
    sh_git(&src, &["update-server-info"]);
    let sha = sh_git(&src, &["rev-parse", "HEAD"]);

    // Dumb-HTTP server: `/flaky` fails once with 503, `/gone` is always 404.
    let flaky = Arc::new(AtomicUsize::new(0));
    let gone = Arc::new(AtomicUsize::new(0));
    let (flaky_hits, gone_hits) = (Arc::clone(&flaky), Arc::clone(&gone));
    let root = src.join(".git");
    #[expect(clippy::disallowed_methods, reason = "local test mock HTTP server")]
    let app = axum::Router::new().fallback(move |req: Request| async move {
        let path = req.uri().path();
        if path.starts_with("/gone/") {
            gone_hits.fetch_add(1, Ordering::SeqCst);
            return Err(StatusCode::NOT_FOUND);
        }
        if flaky_hits.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let file = path.trim_start_matches("/flaky/");
        std::fs::read(root.join(file)).map_err(|_| StatusCode::NOT_FOUND)
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let ws = tmp.path().join("a").join("workspace");
    std::fs::create_dir_all(ws.parent().unwrap()).unwrap();
    checkout_revision(
        &format!("{base}/flaky"),
        &commit(&sha),
        None,
        &ws,
        None,
        &local_http(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();

    let ws = tmp.path().join("b").join("workspace");
    std::fs::create_dir_all(ws.parent().unwrap()).unwrap();
    let err = checkout_revision(
        &format!("{base}/gone"),
        &commit(&sha),
        None,
        &ws,
        None,
        &local_http(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap_err();
    assert!(!err.is_retryable(), "{err}");
    assert_eq!(gone.load(Ordering::SeqCst), 1);

    for stderr in [
        "fatal: Authentication failed for 'https://example.com/r.git/'",
        "fatal: couldn't find remote ref refs/heads/nope",
        "git@host: Permission denied (publickey).",
    ] {
        assert!(!transport::is_transient(stderr), "{stderr}");
    }
}

#[tokio::test]
async fn publish_with_required_changes_allows_clean_checkout_ahead_of_base() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    std::fs::write(src.join("f.txt"), "base\n").unwrap();
    sh_git(&src, &["add", "."]);
    sh_git(&src, &["commit", "-qm", "base"]);
    let base = commit(&sh_git(&src, &["rev-parse", "HEAD"]));

    std::fs::write(src.join("f.txt"), "ahead\n").unwrap();
    sh_git(&src, &["add", "."]);
    sh_git(&src, &["commit", "-qm", "step commit"]);
    let ahead = commit(&sh_git(&src, &["rev-parse", "HEAD"]));
    let url = src.to_string_lossy().into_owned();

    let ws = tmp.path().join("ahead").join("workspace");
    checkout_revision(
        &url,
        &ahead,
        None,
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();

    let pushed = publish_revision(
        &ws,
        &url,
        "refs/heads/factory/ahead",
        "msg",
        &factory_core::forge::CommitAuthor::default(),
        None,
        &RemoteGuard::default(),
        Some(&base),
    )
    .await
    .unwrap();
    assert_eq!(pushed, ahead);
    assert_eq!(
        commit(&sh_git(&src, &["rev-parse", "refs/heads/factory/ahead"])),
        ahead
    );
}

#[tokio::test]
async fn publish_with_required_changes_refuses_clean_checkout_at_base() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    std::fs::write(src.join("f.txt"), "base\n").unwrap();
    sh_git(&src, &["add", "."]);
    sh_git(&src, &["commit", "-qm", "base"]);
    let base = commit(&sh_git(&src, &["rev-parse", "HEAD"]));
    let url = src.to_string_lossy().into_owned();

    let ws = tmp.path().join("at-base").join("workspace");
    checkout_revision(
        &url,
        &base,
        None,
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();

    let err = publish_revision(
        &ws,
        &url,
        "refs/heads/factory/at-base",
        "msg",
        &factory_core::forge::CommitAuthor::default(),
        None,
        &RemoteGuard::default(),
        Some(&base),
    )
    .await
    .unwrap_err();
    assert!(!err.is_retryable(), "{err}");
    assert!(!err.side_effect_started, "{err}");
    assert!(err.to_string().contains("no changes to publish"), "{err}");
    // Ref must not have been pushed.
    let ref_check = std::process::Command::new("git")
        .current_dir(&src)
        .args(["rev-parse", "--verify", "refs/heads/factory/at-base"])
        .output()
        .unwrap();
    assert!(!ref_check.status.success());
}

#[tokio::test]
async fn publish_with_required_changes_commits_dirty_checkout_at_base() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    sh_git(&src, &["init", "-q", "-b", "main", "."]);
    sh_git(&src, &["config", "user.email", "a@b"]);
    sh_git(&src, &["config", "user.name", "t"]);
    std::fs::write(src.join("f.txt"), "base\n").unwrap();
    sh_git(&src, &["add", "."]);
    sh_git(&src, &["commit", "-qm", "base"]);
    let base = commit(&sh_git(&src, &["rev-parse", "HEAD"]));
    let url = src.to_string_lossy().into_owned();

    let ws = tmp.path().join("dirty").join("workspace");
    checkout_revision(
        &url,
        &base,
        None,
        &ws,
        None,
        &RemoteGuard::default(),
        &CheckoutPolicy::unbounded(),
    )
    .await
    .unwrap();
    std::fs::write(ws.join("f.txt"), "dirty\n").unwrap();

    let pushed = publish_revision(
        &ws,
        &url,
        "refs/heads/factory/dirty",
        "msg",
        &factory_core::forge::CommitAuthor::default(),
        None,
        &RemoteGuard::default(),
        Some(&base),
    )
    .await
    .unwrap();
    assert_ne!(pushed, base);
    assert_eq!(
        commit(&sh_git(&src, &["rev-parse", "refs/heads/factory/dirty"])),
        pushed
    );
}
