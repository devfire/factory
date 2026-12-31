//! `--base-commit` resolution: turns what the user typed into the immutable
//! SHA the control-plane API accepts, using this machine's git.

use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;

pub(super) fn is_full_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The control-plane API only accepts an immutable 40/64-char SHA (see
/// `factory_api::dto::validate_base_commit_sha`), so refs, `HEAD`, branch/tag
/// names and short SHAs are resolved here, once, before the run is created.
pub(super) fn resolve_base_commit(repo: &str, base_commit: &str) -> Result<String> {
    if is_full_sha(base_commit) {
        return Ok(base_commit.to_owned());
    }
    if base_commit.starts_with('-') {
        anyhow::bail!("--base-commit `{base_commit}` must not start with `-`");
    }
    let repo_str = repo.strip_prefix("file://").unwrap_or(repo);
    let repo_str = match repo_str.strip_prefix("localhost") {
        Some(rest) if rest.starts_with('/') => rest,
        _ => repo_str,
    };
    let repo_path = Path::new(repo_str);
    if !repo_path.is_dir() {
        if base_commit == "HEAD" || base_commit.starts_with("refs/") {
            return resolve_remote_ref(repo, base_commit);
        }
        anyhow::bail!(
            "--base-commit `{base_commit}` is not a full SHA, HEAD or `refs/...` ref and \
             repo `{repo}` is not a local directory to resolve it in; \
             pass a full commit SHA, HEAD or a `refs/...` ref"
        );
    }
    let rev = format!("{base_commit}^{{commit}}");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["rev-parse", "--verify"])
        .arg(&rev)
        .output()
        .with_context(|| format!("failed to run git in local repo `{repo}`"))?;
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() || !is_full_sha(&sha) {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        anyhow::bail!(
            "could not resolve --base-commit `{base_commit}` in local repo `{repo}`\
             {detail}: if the repo has no commits yet, make an initial commit \
             (`git -C {repo} add -A && git -C {repo} commit -m init`) or pass a full commit SHA",
            detail = if stderr.is_empty() {
                String::new()
            } else {
                format!(" ({stderr})")
            }
        );
    }
    Ok(sha)
}

/// Asks the remote what `name` points at, preferring the peeled commit of an
/// annotated tag over the tag object.
fn resolve_remote_ref(repo: &str, name: &str) -> Result<String> {
    let peeled = format!("{name}^{{}}");
    let output = Command::new("git")
        .args(["ls-remote", "--", repo, name, &peeled])
        .output()
        .with_context(|| format!("failed to run `git ls-remote` for `{repo}`"))?;
    if !output.status.success() {
        anyhow::bail!(
            "could not list refs of `{repo}`: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let listing = String::from_utf8_lossy(&output.stdout);
    // ls-remote matches patterns by suffix, so compare names exactly.
    let find = |wanted: &str| {
        listing
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find_map(|(sha, found)| (found == wanted && is_full_sha(sha)).then_some(sha))
    };
    find(&peeled)
        .or_else(|| find(name))
        .map(str::to_owned)
        .with_context(|| format!("ref `{name}` not found in `{repo}`"))
}

#[cfg(test)]
mod tests {
    use super::{resolve_base_commit, resolve_remote_ref};
    use std::path::Path;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.email=test@example.com", "-c", "user.name=Test"])
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn full_sha_passes_through_and_symbolic_remote_rev_fails() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            resolve_base_commit("https://example.com/repo.git", sha).unwrap(),
            sha
        );
        assert!(
            resolve_base_commit("https://example.com/repo.git", "main").is_err(),
            "symbolic rev for a remote repo must fail fast, not reach the API as 422"
        );
    }

    #[test]
    fn head_resolves_in_local_repo_and_fails_clearly_when_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        git(dir.path(), &["init", "--quiet"]);
        // No commits yet: HEAD does not exist.
        let err = resolve_base_commit(dir.path().to_str().unwrap(), "HEAD")
            .expect_err("empty repo must fail");
        assert!(format!("{err:#}").contains("no commits yet"), "{err:#}");

        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        git(dir.path(), &["add", "a.txt"]);
        git(dir.path(), &["commit", "--quiet", "-m", "init"]);
        let sha = resolve_base_commit(dir.path().to_str().unwrap(), "HEAD").unwrap();
        assert_eq!(sha.len(), 40);
        assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn file_url_resolves_in_local_repo() {
        let dir = tempfile::tempdir().expect("tempdir");
        git(dir.path(), &["init", "--quiet"]);
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        git(dir.path(), &["add", "a.txt"]);
        git(dir.path(), &["commit", "--quiet", "-m", "init"]);
        let file_url = format!("file://{}", dir.path().display());
        let sha = resolve_base_commit(&file_url, "HEAD").unwrap();
        assert_eq!(sha.len(), 40);
        // HEAD is also what `ls-remote` reports for a remote repository.
        assert_eq!(resolve_remote_ref(&file_url, "HEAD").unwrap(), sha);
        // An annotated tag resolves to its commit, not the tag object.
        git(dir.path(), &["tag", "-a", "v1", "-m", "v1"]);
        assert_eq!(resolve_remote_ref(&file_url, "refs/tags/v1").unwrap(), sha);
    }
}
