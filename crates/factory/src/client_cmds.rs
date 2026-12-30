use anyhow::{Context, Result};
use clap::Args;
use factory_api::client::RunStreamMessage;
use factory_api::client::{ClientError, FactoryClient, SnapshotStream};
use factory_api::dto::{
    CreateRunApiRequest, DecideApprovalApiRequest, RunLimitsApiDto, ValidateWorkflowApiResponse,
};
use factory_core::ids::IdempotencyKey;
use factory_core::model::CostUsd;
use secrecy::ExposeSecret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{IsTerminal as _, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::terminal::{print_untrusted, writeln_untrusted_to};
use crate::workflow_cmds::resolve_workflow_id;

#[derive(Debug, Args)]
pub(crate) struct RunCmdArgs {
    /// Bare repository URL; reached without any forge credential.
    #[arg(
        long,
        required_unless_present = "repository",
        conflicts_with = "repository"
    )]
    pub repo: Option<String>,
    /// Registered repository UUID (see `factory repo list`); required to
    /// open pull requests.
    #[arg(long)]
    pub repository: Option<Uuid>,
    /// Full commit SHA, or a ref resolved to one before submitting. With
    /// --repository the server resolves HEAD, a branch or tag name, or
    /// `refs/heads/...` / `refs/tags/...` through its GitHub App. With --repo
    /// this machine's git resolves HEAD or `refs/...` (any revision for a
    /// local directory).
    #[arg(long)]
    pub base_commit: String,
    #[arg(long)]
    pub prompt: String,
    /// Saved workflow UUID or exact active name (mutually exclusive with --workflow-name/--workflow-file).
    #[arg(long, conflicts_with_all = ["workflow_name", "workflow_file"])]
    pub workflow: Option<String>,
    /// Optional revision number for --workflow (defaults to latest revision).
    #[arg(long, requires = "workflow")]
    pub workflow_revision: Option<u32>,
    /// Inline workflow name (optional, derived from the YAML `name:` field when
    /// omitted; requires --workflow-file; mutually exclusive with --workflow).
    #[arg(long, requires = "workflow_file")]
    pub workflow_name: Option<String>,
    /// Path to a workflow DSL YAML file (workflow name is derived from the file
    /// unless --workflow-name is given; mutually exclusive with --workflow).
    #[arg(long)]
    pub workflow_file: Option<PathBuf>,
    /// Verification command tokens (e.g. --verify cargo --verify test).
    #[arg(long)]
    pub verify: Vec<String>,
    /// Client idempotency key. Generated once per CLI invocation if omitted;
    /// resumable CI/automation MUST pass `--idempotency-key` explicitly to prevent duplicates across crashes.
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Cost budget for this run. Omitted: the server's default, capped by the
    /// repository's ceiling.
    #[arg(long)]
    pub max_cost_usd: Option<f64>,
    /// Tenant LLM provider connection UUID for an inline run
    /// (repeatable, ≤1 per provider kind; issue #52).
    #[arg(long = "llm-provider-id")]
    pub llm_provider_ids: Vec<Uuid>,
    /// Tenant MCP server name or UUID for an inline run (repeatable;
    /// tenant admin required). Only valid with `--workflow-file`
    /// (inline runs); saved-workflow runs use admin workflow bindings
    /// (`factory workflow bind-mcp`) instead.
    #[arg(long = "mcp-server")]
    pub mcp_servers: Vec<String>,
}

pub(crate) fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    print_untrusted(&json)?;
    Ok(())
}

pub(crate) fn resolve_idempotency_key(raw: Option<String>, prefix: &str) -> Result<IdempotencyKey> {
    let key_raw = raw.unwrap_or_else(|| format!("{prefix}-{}", Uuid::new_v4()));
    IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")
}

pub(crate) fn build_client(api: &ApiClientArgs) -> Result<FactoryClient> {
    let api_url = api.resolved_api_url();
    let token = crate::credentials::load(&api_url)
        .context("failed to read stored CLI credentials")?
        .context("no stored CLI session token; run `factory login` first")?;
    FactoryClient::new(&api_url, token).context("failed to initialize control-plane API client")
}

/// `factory secret-keygen` — print the serve/worker env lines for a new pair.
pub(crate) fn cmd_secret_keygen(key_id: &str) -> Result<()> {
    let (public_key, private_key) = factory_core::llm_crypto::generate_keypair();
    let mut stdout = std::io::stdout();
    writeln!(stdout, "FACTORY_SECRET_ENCRYPTION_PUBKEY={public_key}")?;
    writeln!(stdout, "FACTORY_SECRET_ENCRYPTION_KEY_ID={key_id}")?;
    writeln!(
        stdout,
        "FACTORY_SECRET_DECRYPTION_KEYS={key_id}={}",
        private_key.expose_secret()
    )?;
    Ok(())
}

/// `factory logout` — revoke the CLI session server-side, drop the file.
pub(crate) async fn cmd_logout(api: &ApiClientArgs) -> Result<()> {
    let mut revocation_failed = None;
    match build_client(api) {
        Ok(client) => {
            // A 401 means the session is already dead: nothing to revoke.
            if let Err(err) = client.logout().await
                && !matches!(&err, ClientError::Api { status, .. } if status.as_u16() == 401)
            {
                revocation_failed = Some(err);
            }
        }
        Err(err) => eprintln!("warning: {err:#}"),
    }
    crate::credentials::clear(&api.resolved_api_url())
        .context("failed to remove stored CLI credentials")?;
    if let Some(err) = revocation_failed {
        anyhow::bail!("server-side revocation failed ({err}); local credentials were removed");
    }
    print_untrusted("Logged out.\n")?;
    Ok(())
}

/// `factory whoami` — prints user, active tenant, and role as JSON.
pub(crate) async fn cmd_whoami(api: &ApiClientArgs) -> Result<()> {
    let client = build_client(api)?;
    let me = client.me().await.context("whoami failed")?;
    print_json(&me)
}

/// `factory tenant use <slug>` — rotate the stored session to a tenant.
pub(crate) async fn cmd_tenant_use(api: &ApiClientArgs, slug: &str) -> Result<()> {
    let client = build_client(api)?;
    let token = client
        .switch_tenant(slug)
        .await
        .context("tenant switch failed")?;
    crate::credentials::save(&token, &api.resolved_api_url())
        .context("failed to store credentials")?;
    print_untrusted(&format!("Active tenant: {slug}\n"))?;
    Ok(())
}

pub(crate) async fn cmd_run(api: &ApiClientArgs, args: RunCmdArgs) -> Result<()> {
    let client = build_client(api)?;
    let key = resolve_idempotency_key(args.idempotency_key, "cli")?;

    if !args.mcp_servers.is_empty() && args.workflow_file.is_none() {
        anyhow::bail!(
            "--mcp-server is only valid for inline runs (--workflow-file); \
             saved-workflow runs use `factory workflow bind-mcp` bindings"
        );
    }
    let mut mcp_server_ids = Vec::with_capacity(args.mcp_servers.len());
    for server in &args.mcp_servers {
        let id = crate::mcp_cmds::resolve_mcp_server_id(&client, server).await?;
        if !mcp_server_ids.contains(&id) {
            mcp_server_ids.push(id);
        }
    }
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
        (None, None, name, Some(file)) => {
            let yaml = read_bounded_workflow_file(&file)?;
            (None, None, name, Some(yaml))
        }
        _ => anyhow::bail!(
            "provide either --workflow <id|name> (with optional --workflow-revision) or --workflow-file <yaml> (with optional --workflow-name)"
        ),
    };
    let base_commit_sha = match (&args.repo, args.repository) {
        (Some(url), _) => resolve_base_commit(url, &args.base_commit)?,
        (None, Some(_)) if is_full_sha(&args.base_commit) => args.base_commit,
        (None, Some(id)) => {
            client
                .resolve_repository_ref(id, &args.base_commit)
                .await
                .with_context(|| format!("failed to resolve --base-commit `{}`", args.base_commit))?
                .base_commit_sha
        }
        (None, None) => anyhow::bail!("provide --repo or --repository"),
    };

    let limits = args
        .max_cost_usd
        .map(|usd| {
            let cost = CostUsd::try_from_usd_f64(usd).context("invalid max_cost_usd")?;
            anyhow::Ok(RunLimitsApiDto {
                max_cost_micros_usd: Some(cost.as_micros()),
                ..RunLimitsApiDto::default()
            })
        })
        .transpose()?;
    let req = CreateRunApiRequest {
        repository_id: args.repository,
        repo_url: args.repo,
        base_commit_sha,
        prompt: args.prompt,
        workflow_id,
        workflow_revision,
        workflow_name,
        workflow_yaml,
        llm_provider_ids: args.llm_provider_ids,
        mcp_server_ids,
        verify_command: args.verify,
        limits,
    };

    let run = client
        .create_run(&key, &req)
        .await
        .context("failed to create run via control-plane API")?;
    print_json(&run)
}

pub(crate) async fn cmd_status(api: &ApiClientArgs, run_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let detail = client
        .get_run_detail(run_id)
        .await
        .context("failed to fetch run status")?;
    print_json(&detail)
}

/// `factory plan` — the plan is agent output; `raw` skips terminal escaping.
pub(crate) async fn cmd_plan(api: &ApiClientArgs, run_id: Uuid, raw: bool) -> Result<()> {
    let client = build_client(api)?;
    let plan = client
        .get_plan(run_id)
        .await
        .context("failed to fetch run plan")?;
    let mut out = String::new();
    match &plan.approval {
        Some(approval) => write!(
            out,
            "# Approval {} (status: {}, sha256: {})\n\n",
            approval.id, approval.status, plan.sha256
        )?,
        None => write!(out, "# No approval requested (sha256: {})\n\n", plan.sha256)?,
    }
    // The exact workflow revision this plan is approved against, with the
    // effective commands that will execute; workflow-authored, so escaped
    // like the plan unless `raw`.
    let mut workflow_info = String::from("Workflow sha256: ");
    workflow_info.push_str(&plan.workflow_sha256);
    if let Some(revision) = plan.workflow_revision {
        workflow_info.push_str(" (revision ");
        workflow_info.push_str(&revision.to_string());
        workflow_info.push(')');
    }
    workflow_info.push('\n');
    for cmd in &plan.effective_commands {
        workflow_info.push_str("Effective command ");
        workflow_info.push_str(&cmd.state_name);
        workflow_info.push_str(": argv=");
        workflow_info
            .push_str(&serde_json::to_string(&cmd.argv).unwrap_or_else(|_| "[]".to_owned()));
        workflow_info.push_str(" env=");
        workflow_info
            .push_str(&serde_json::to_string(&cmd.env).unwrap_or_else(|_| "{}".to_owned()));
        workflow_info.push('\n');
    }
    workflow_info.push_str("Workflow YAML:\n");
    workflow_info.push_str(&plan.workflow_yaml);
    out.push_str(&workflow_info);
    out.push_str("\nPlan:\n");
    out.push_str(&plan.body_utf8);
    out.push('\n');
    if raw {
        let mut stdout = std::io::stdout();
        stdout.write_all(out.as_bytes())?;
        stdout.flush()?;
    } else {
        print_untrusted(&out)?;
    }
    Ok(())
}

pub(crate) async fn cmd_cancel_run(
    api: &ApiClientArgs,
    run_id: Uuid,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let key = resolve_idempotency_key(idempotency_key, "cancel")?;
    let run = client
        .cancel_run(run_id, &key)
        .await
        .context("failed to cancel run")?;
    print_json(&run)
}

pub(crate) async fn cmd_decide_approval(
    api: &ApiClientArgs,
    run_id: Uuid,
    decision: DecideApprovalApiRequest,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let verb = match &decision {
        DecideApprovalApiRequest::Approve { .. } => "approve",
        DecideApprovalApiRequest::Reject { .. } => "reject",
    };
    let key = resolve_idempotency_key(idempotency_key, verb)?;
    let approval = client
        .decide_approval(run_id, &key, &decision)
        .await
        .with_context(|| format!("failed to {verb} run"))?;
    print_json(&approval)
}

pub(crate) async fn cmd_events(
    api: &ApiClientArgs,
    run_id: Uuid,
    after_seq: i64,
    limit: Option<u32>,
) -> Result<()> {
    let Some(limit) = limit else {
        return follow_events(api, run_id, after_seq).await;
    };
    let client = build_client(api)?;
    let events = client
        .list_events(run_id, Some(after_seq), Some(limit))
        .await
        .context("failed to fetch run events")?;
    print_json(&events)
}

/// `factory events --follow`.
async fn follow_events(api: &ApiClientArgs, run_id: Uuid, after_seq: i64) -> Result<()> {
    let client = build_client(api)?;
    let mut stream = client
        .stream_run_events(run_id, Some(after_seq))
        .await
        .context("failed to follow run events")?;
    let mut stdout = std::io::stdout();
    let is_tty = stdout.is_terminal();
    while let Some(message) = stream.next().await.context("run event stream failed")? {
        let RunStreamMessage::Event(event) = message else {
            continue;
        };
        if write_followed_event(&mut stdout, &event, is_tty)? {
            return Ok(());
        }
    }
    require_run_succeeded(&client, run_id).await
}

/// Writes each snapshot of a live stream as one JSON line until the reader
/// goes away or the stream fails.
pub(crate) async fn print_snapshots<T>(mut stream: SnapshotStream<'_, T>) -> Result<()>
where
    T: DeserializeOwned + Serialize,
{
    let mut stdout = std::io::stdout();
    let is_tty = stdout.is_terminal();
    loop {
        let snapshot = stream.next().await.context("live stream failed")?;
        if write_followed_event(&mut stdout, &snapshot, is_tty)? {
            return Ok(());
        }
    }
}

/// Serializes one followed event and writes it as a line, returning `true` if
/// writing failed (e.g. a closed pipe in `| head`).
fn write_followed_event<T: Serialize>(
    out: &mut impl Write,
    event: &T,
    is_tty: bool,
) -> Result<bool> {
    let line = serde_json::to_string(event).context("failed to encode run event")?;
    match writeln_untrusted_to(out, &line, is_tty) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(err.into()),
    }
}

/// After a follow stream ends, fail the command unless the run succeeded, so
/// CI following a failed run exits non-zero. A still-running run (the stream
/// ended early) is not a failure.
pub(crate) async fn require_run_succeeded(client: &FactoryClient, run_id: Uuid) -> Result<()> {
    let detail = client
        .get_run_detail(run_id)
        .await
        .context("failed to fetch run status after follow")?;
    match detail.run.status {
        factory_api::dto::RunStatusResponse::Succeeded
        | factory_api::dto::RunStatusResponse::Pending
        | factory_api::dto::RunStatusResponse::Running
        | factory_api::dto::RunStatusResponse::WaitingApproval { .. } => Ok(()),
        status @ (factory_api::dto::RunStatusResponse::Failed { .. }
        | factory_api::dto::RunStatusResponse::Cancelled
        | factory_api::dto::RunStatusResponse::TimedOut) => {
            anyhow::bail!("run finished with status {status:?}")
        }
    }
}

/// `factory validate`. Offline by default, with this binary's DSL; `remote`
/// asks the server, whose DSL version is what runs.
pub(crate) async fn cmd_validate(path: &Path, remote: Option<&ApiClientArgs>) -> Result<()> {
    let failed = || format!("workflow `{}` failed validation", path.display());
    let yaml = read_bounded_workflow_file(path)?;
    if let Some(api) = remote {
        let response = build_client(api)?
            .validate_workflow(yaml)
            .await
            .with_context(failed)?;
        return print_json(&response);
    }
    let def = factory_dsl::parse_and_validate_reader(yaml.as_bytes()).with_context(failed)?;
    let canonical_sha256 =
        factory_dsl::canonical_sha256(&def).context("failed to hash canonical workflow")?;
    print_json(&ValidateWorkflowApiResponse {
        valid: true,
        state_count: def.states.len(),
        name: def.name,
        start_at: def.start_at,
        canonical_sha256,
    })
}

fn is_full_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The control-plane API only accepts an immutable 40/64-char SHA (see
/// `factory_api::dto::validate_base_commit_sha`), so refs, `HEAD`, branch/tag
/// names and short SHAs are resolved here, once, before the run is created.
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

pub(crate) fn read_bounded_workflow_file(path: &Path) -> Result<String> {
    read_bounded_file(path, factory_dsl::MAX_WORKFLOW_YAML_BYTES, "workflow")
}

/// A UTF-8 `what` file of at most `max_bytes`.
pub(crate) fn read_bounded_file(path: &Path, max_bytes: usize, what: &str) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("failed to open {what} file `{}`", path.display()))?;
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read {what} file `{}`", path.display()))?;
    if buf.len() > max_bytes {
        anyhow::bail!(
            "{what} file `{}` exceeds maximum size of {max_bytes} bytes",
            path.display()
        );
    }
    String::from_utf8(buf)
        .with_context(|| format!("{what} file `{}` is not valid UTF-8", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{resolve_base_commit, resolve_remote_ref, write_followed_event};
    use std::io;
    use std::path::Path;
    use std::process::Command;

    struct BrokenPipe;

    impl io::Write for BrokenPipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn followed_events_escape_c1_and_bidi_controls_for_tty_and_keep_raw_for_pipe() {
        let event = serde_json::json!({ "msg": "ok\u{009B}2J\u{202E}rev" });

        let mut tty = Vec::new();
        assert!(!write_followed_event(&mut tty, &event, true).unwrap());
        let tty_line = String::from_utf8(tty).unwrap();
        assert!(!tty_line.contains('\u{009B}'), "{tty_line:?}");
        assert!(!tty_line.contains('\u{202E}'), "{tty_line:?}");
        assert!(tty_line.contains("\\u009b"), "{tty_line:?}");
        assert!(tty_line.contains("\\u202e"), "{tty_line:?}");
        assert!(tty_line.ends_with('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&tty_line).unwrap(),
            event
        );

        let mut piped = Vec::new();
        assert!(!write_followed_event(&mut piped, &event, false).unwrap());
        let piped_line = String::from_utf8(piped).unwrap();
        assert!(piped_line.contains('\u{009B}'), "{piped_line:?}");
        assert!(piped_line.contains('\u{202E}'), "{piped_line:?}");
        assert!(piped_line.ends_with('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&piped_line).unwrap(),
            event
        );

        assert!(write_followed_event(&mut BrokenPipe, &event, true).unwrap());
    }

    #[test]
    fn followed_event_write_failures_other_than_a_closed_pipe_are_errors() {
        struct FullDisk;

        impl io::Write for FullDisk {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::StorageFull))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let event = serde_json::json!({ "msg": "hi" });
        assert!(write_followed_event(&mut FullDisk, &event, false).is_err());
    }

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
