use super::*;
use std::path::Path;

#[test]
fn git_isolation_pins_dangerous_settings() {
    assert!(GIT_ISOLATION.contains(&"core.hooksPath=/dev/null"));
    assert!(GIT_ISOLATION.contains(&"credential.helper="));
    assert!(
        GIT_ALLOW_PROTOCOL
            .split(':')
            .all(|p| p == "file" || p == "https" || p == "http" || p == "ssh")
    );
    assert!(GIT_ISOLATION.contains(&"http.followRedirects=false"));
    assert!(GIT_ISOLATION.contains(&"commit.gpgsign=false"));
}

#[test]
fn host_git_dir_is_outside_worktree() {
    assert_eq!(
        host_git_dir(Path::new("/tmp/x/workspace")),
        Path::new("/tmp/x/.factory-git")
    );
}

#[tokio::test]
async fn brokered_auth_restricts_git_to_https_only() {
    use crate::forge::HttpForgeBroker;
    use factory_core::forge::{ForgeConfig, ForgeToken};
    use std::collections::HashMap;

    let canary = "canary-broker-token-xyz";
    let broker = HttpForgeBroker::new(
        reqwest::Client::new(),
        ForgeConfig::with_public_defaults(),
        HashMap::from([("github.com".to_owned(), ForgeToken::new(canary.to_owned()))]),
    );
    let auth = broker
        .git_auth_for("https://github.com/org/repo.git")
        .unwrap();
    let err = run_git(
        None,
        &["ls-remote", "http://127.0.0.1:1/org/repo.git"],
        Some(&auth),
    )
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
    checkout_revision(&url, sha.trim(), &ws, None)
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
    let sha2 = publish_revision(&ws, &url, "refs/heads/factory/test", "msg", None)
        .await
        .unwrap();
    assert_eq!(sha2, sha.trim());
    assert!(!marker.exists());
    assert_eq!(
        sh_git(&src, &["rev-parse", "refs/heads/factory/test"]).trim(),
        sha2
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
    checkout_revision(&url, sha.trim(), &ws, None)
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

    let res = publish_revision(&ws, &url, "refs/heads/factory/test", "msg", None).await;
    assert!(!marker.exists(), "nested repository config was executed");
    let err = res.unwrap_err().to_string();
    assert!(err.contains("nested git repository"), "{err}");
}
