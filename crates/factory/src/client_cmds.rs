use anyhow::{Context, Result};
use factory_api::client::FactoryClient;
use factory_api::dto::{CreateRunApiRequest, DecideApprovalApiRequest, RunLimitsApiDto};
use factory_core::ids::IdempotencyKey;
use factory_core::model::CostUsd;
use secrecy::SecretString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::workflow_cmds::resolve_workflow_id;

pub(crate) struct RunCmdArgs {
    pub repo: String,
    pub base_commit: String,
    pub prompt: String,
    pub workflow: Option<String>,
    pub workflow_revision: Option<u32>,
    pub workflow_name: Option<String>,
    pub workflow_file: Option<PathBuf>,
    pub verify: Vec<String>,
    pub idempotency_key: Option<String>,
    pub max_cost_usd: f64,
}

pub(crate) fn build_client(api: &ApiClientArgs) -> Result<FactoryClient> {
    FactoryClient::new(&api.api_url, SecretString::from(api.api_key.clone()))
        .context("failed to initialize control-plane API client")
}

pub(crate) async fn cmd_run(api: &ApiClientArgs, args: RunCmdArgs) -> Result<()> {
    let client = build_client(api)?;
    let key_raw = args
        .idempotency_key
        .unwrap_or_else(|| format!("cli-{}", Uuid::new_v4()));
    let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;

    let (workflow_id, workflow_revision, workflow_name, workflow_yaml) = match (
        args.workflow,
        args.workflow_revision,
        args.workflow_name,
        args.workflow_file,
    ) {
        (Some(target), rev, None, None) => {
            let id = resolve_workflow_id(&client, &target).await?;
            (Some(id), rev, None, None)
        }
        (None, None, Some(name), Some(file)) => {
            let yaml = read_bounded_workflow_file(&file)?;
            (None, None, Some(name), Some(yaml))
        }
        _ => anyhow::bail!(
            "provide either --workflow <id|name> (with optional --workflow-revision) or both --workflow-name and --workflow-file"
        ),
    };
    let base_commit_sha = resolve_base_commit(&args.repo, &args.base_commit)?;

    let max_cost_usd =
        CostUsd::try_from_usd_f64(args.max_cost_usd).context("invalid max_cost_usd")?;
    let req = CreateRunApiRequest {
        repo_url: args.repo,
        base_commit_sha,
        prompt: args.prompt,
        workflow_id,
        workflow_revision,
        workflow_name,
        workflow_yaml,
        verify_command: args.verify,
        limits: Some(RunLimitsApiDto {
            max_cost_micros_usd: Some(max_cost_usd.as_micros()),
            ..RunLimitsApiDto::default()
        }),
    };

    let run = client
        .create_run(&key, &req)
        .await
        .context("failed to create run via control-plane API")?;
    println!("{}", serde_json::to_string_pretty(&run)?);
    Ok(())
}

pub(crate) async fn cmd_status(api: &ApiClientArgs, run_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let detail = client
        .get_run_detail(run_id)
        .await
        .context("failed to fetch run status")?;
    println!("{}", serde_json::to_string_pretty(&detail)?);
    Ok(())
}

pub(crate) async fn cmd_plan(api: &ApiClientArgs, run_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let plan = client
        .get_plan(run_id)
        .await
        .context("failed to fetch run plan")?;
    println!(
        "# Approval {} (status: {}, sha256: {})\n",
        plan.approval.id, plan.approval.status, plan.sha256
    );
    println!("{}", plan.body_utf8);
    Ok(())
}

pub(crate) async fn cmd_approve(
    api: &ApiClientArgs,
    run_id: Uuid,
    comment: Option<String>,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let key_raw = idempotency_key.unwrap_or_else(|| format!("approve-{}", Uuid::new_v4()));
    let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
    let approval = client
        .decide_approval(run_id, &key, &DecideApprovalApiRequest::Approve { comment })
        .await
        .context("failed to approve run")?;
    println!("{}", serde_json::to_string_pretty(&approval)?);
    Ok(())
}

pub(crate) async fn cmd_reject(
    api: &ApiClientArgs,
    run_id: Uuid,
    feedback: String,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let key_raw = idempotency_key.unwrap_or_else(|| format!("reject-{}", Uuid::new_v4()));
    let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
    let approval = client
        .decide_approval(run_id, &key, &DecideApprovalApiRequest::Reject { feedback })
        .await
        .context("failed to reject run")?;
    println!("{}", serde_json::to_string_pretty(&approval)?);
    Ok(())
}

pub(crate) async fn cmd_events(
    api: &ApiClientArgs,
    run_id: Uuid,
    after_seq: i64,
    limit: u32,
) -> Result<()> {
    let client = build_client(api)?;
    let events = client
        .list_events(run_id, Some(after_seq), Some(limit))
        .await
        .context("failed to fetch run events")?;
    println!("{}", serde_json::to_string_pretty(&events)?);
    Ok(())
}

pub(crate) fn cmd_validate(path: &Path) -> Result<()> {
    let file = File::open(path)
        .with_context(|| format!("failed to open workflow file `{}`", path.display()))?;
    let def = factory_dsl::parse_and_validate_reader(file)
        .with_context(|| format!("workflow `{}` failed validation", path.display()))?;
    let canonical_sha256 =
        factory_dsl::canonical_sha256(&def).context("failed to hash canonical workflow")?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "valid": true,
            "name": def.name,
            "start_at": def.start_at,
            "state_count": def.states.len(),
            "canonical_sha256": canonical_sha256,
        }))?
    );
    Ok(())
}

fn is_full_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The control-plane API only accepts an immutable 40/64-char SHA or a `refs/...`
/// ref (see `factory_api::dto::validate_base_commit_sha`), so symbolic revisions
/// like `HEAD`, branch/tag names and short SHAs must be resolved locally first.
fn resolve_base_commit(repo: &str, base_commit: &str) -> Result<String> {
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
        if base_commit.starts_with("refs/") {
            return Ok(base_commit.to_owned());
        }
        anyhow::bail!(
            "--base-commit `{base_commit}` is not a full SHA or `refs/...` ref and \
             repo `{repo}` is not a local directory to resolve it in; \
             pass a full commit SHA or a `refs/...` ref"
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

pub(crate) fn read_bounded_workflow_file(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("failed to open workflow file `{}`", path.display()))?;
    let cap = (factory_dsl::MAX_WORKFLOW_YAML_BYTES as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read workflow file `{}`", path.display()))?;
    if buf.len() > factory_dsl::MAX_WORKFLOW_YAML_BYTES {
        anyhow::bail!(
            "workflow file `{}` exceeds maximum size of {} bytes",
            path.display(),
            factory_dsl::MAX_WORKFLOW_YAML_BYTES
        );
    }
    String::from_utf8(buf)
        .with_context(|| format!("workflow file `{}` is not valid UTF-8", path.display()))
}

#[cfg(test)]
mod tests {
    use super::resolve_base_commit;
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
    fn full_sha_and_remote_refs_pass_through() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            resolve_base_commit("https://example.com/repo.git", sha).unwrap(),
            sha
        );
        assert_eq!(
            resolve_base_commit("https://example.com/repo.git", "refs/heads/main").unwrap(),
            "refs/heads/main"
        );
        assert!(
            resolve_base_commit("https://example.com/repo.git", "HEAD").is_err(),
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
    }
}
