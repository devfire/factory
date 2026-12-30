use super::capture::{StdoutMode, run_bwrap_and_capture};
use super::command::{SandboxCommand, SandboxPaths, build_bwrap_command, resolve_sandbox_command};
use super::config::BubblewrapConfig;
use super::git_trace::GitSpan;
use super::outcome::{PostCapture, finish_after_capture, with_grant_spend};
use super::providers::push_unique_secrets;
use super::publish::Publication;
use super::quota::DiskQuotaDirs;
use super::repo_token::with_repository_token;
use super::{launch_err, memfd, ws_err};
use crate::forge::GitAuth;
use crate::git::{self, CheckoutPolicy, MirrorSource, RemoteGuard};
use crate::path::write_input_file;
use crate::proxy::{CredentialProxy, Provider};
use async_trait::async_trait;
use factory_core::error::{HarnessError, HarnessErrorKind};
use factory_core::forge::TokenScope;
use factory_core::model::{HarnessCommand, HarnessRequest, OutputSink, TaskOutcome};
use factory_core::ports::HarnessRunner;
use factory_core::trace::{GitOperation, TraceSink};
use secrecy::{ExposeSecret as _, SecretString};
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::OnceCell;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Recognisable prefix of a task scratch directory in `TMPDIR`, so a
/// later worker can find and sweep leftovers from a killed worker (#530).
pub(super) const SCRATCH_PREFIX: &str = "factory-scratch-";
/// Lock file held for the whole life of a scratch directory.
pub(super) const SCRATCH_LOCK_FILE: &str = ".factory-scratch.lock";

/// Bubblewrap-based `HarnessRunner` executing `omp` YOLO and verification commands
/// in unprivileged Linux namespaces with `--die-with-parent`.
#[derive(Debug, Clone)]
pub struct BubblewrapRunner {
    pub(super) config: BubblewrapConfig,
    /// Lazily created per-worker credential proxy (no TCP listener; grants
    /// are served on per-task Unix sockets only).
    pub(super) proxy: Arc<OnceCell<Arc<CredentialProxy>>>,
    /// Real provider key values present in the worker environment, loaded
    /// once at runner construction (for output redaction only — never
    /// placed in a sandbox, argv, or log).
    pub(super) env_secret_values: Vec<SecretString>,
}

impl BubblewrapRunner {
    #[must_use]
    pub fn new(config: BubblewrapConfig) -> Self {
        // A previous worker may have been killed mid-task, leaving its
        // (multi-GiB) scratch trees in TMPDIR. Sweep unlocked leftovers
        // before this worker takes any task.
        sweep_scratch_leftovers();
        let env_secret_values = Provider::ALL
            .iter()
            .filter_map(|p| std::env::var(p.env_var()).ok())
            .filter(|v| !v.is_empty())
            .map(SecretString::from)
            .collect();
        Self {
            config,
            proxy: Arc::new(OnceCell::new()),
            env_secret_values,
        }
    }

    pub(super) async fn credential_proxy(&self) -> Result<Arc<CredentialProxy>, HarnessError> {
        self.proxy
            .get_or_try_init(|| async {
                CredentialProxy::with_mcp_egress_policy(
                    &factory_core::egress::EgressNetworkPolicy::new(
                        self.config.mcp_private_allowlist.clone(),
                    ),
                    self.config.provider_hosted_tools.clone(),
                )
                .map(Arc::new)
                .map_err(|e| launch_err(format!("failed to start LLM credential proxy: {e}"), true))
            })
            .await
            .map(Arc::clone)
    }
}

/// One task's scratch tree: the root plus its workspace, input and output
/// dirs. Built once in `execute` and passed through, instead of recomputing
/// the root from `workspace_dir.parent()` at each use.
#[derive(Debug, Clone)]
pub(super) struct ScratchLayout {
    pub(super) root: PathBuf,
    pub(super) workspace_dir: PathBuf,
    pub(super) in_dir: PathBuf,
    pub(super) out_dir: PathBuf,
}

impl ScratchLayout {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            workspace_dir: root.join("workspace"),
            in_dir: root.join("in"),
            out_dir: root.join("out"),
        }
    }
}

#[async_trait]
impl HarnessRunner for BubblewrapRunner {
    async fn execute(
        &self,
        req: HarnessRequest,
        deadline: Instant,
        cancel: CancellationToken,
        output: OutputSink,
        trace: TraceSink,
    ) -> Result<TaskOutcome, HarnessError> {
        // Fail fast before doing any work (incl. scratch creation) if the
        // task is already cancelled or past its deadline.
        if cancel.is_cancelled() {
            return Err(HarnessError::new(HarnessErrorKind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::new(HarnessErrorKind::Timeout));
        }
        let scratch = create_scratch()?;
        // Hold the scratch lock for the whole task: a worker starting
        // meanwhile sweeps only unlocked leftovers, so this tree is kept.
        let _scratch_lock = lock_scratch(scratch.path())?;
        let layout = ScratchLayout::new(scratch.path());
        let result = self
            .execute_inner(req, &layout, deadline, cancel, &output, &trace)
            .await;
        // Deleting the workspace (potentially multi-GiB incl. `target/`)
        // is offloaded to the blocking pool so a Tokio worker is never
        // stalled by it, on every exit path. `close_scratch` also handles
        // read-only dirs a sandbox may leave behind (see #292).
        drop(tokio::task::spawn_blocking(move || close_scratch(scratch)).await);
        result
    }
}

impl BubblewrapRunner {
    // The private half of `execute`: its arguments are that call's.
    #[allow(clippy::too_many_arguments)]
    async fn execute_inner(
        &self,
        req: HarnessRequest,
        layout: &ScratchLayout,
        deadline: Instant,
        cancel: CancellationToken,
        output: &OutputSink,
        trace: &TraceSink,
    ) -> Result<TaskOutcome, HarnessError> {
        let workspace_dir = layout.workspace_dir.clone();
        let in_dir = layout.in_dir.clone();
        let out_dir = layout.out_dir.clone();

        let span = GitSpan::start(trace, GitOperation::Checkout);
        span.finish(self.checkout(&req, layout, deadline, &cancel).await)?;

        let SandboxCommand {
            argv,
            stdin,
            max_output_bytes,
        } = if matches!(req.command, HarnessCommand::GitPublish) {
            return self
                .execute_git_publish(&req, &workspace_dir, deadline, cancel, trace)
                .await;
        } else {
            resolve_sandbox_command(&req)?
        };

        // Fail fast before spawning `bwrap` if the deadline/cancel already hit.
        if cancel.is_cancelled() {
            return Err(HarnessError::new(HarnessErrorKind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::new(HarnessErrorKind::Timeout));
        }
        let mut session = self
            .setup_proxy_session(&req, &layout.root, deadline, &cancel, trace)
            .await?;
        let skills_dir = (!req.skills.is_empty()).then(|| layout.root.join("skills"));
        let cmd = build_bwrap_command(
            &self.config,
            &req,
            &argv,
            SandboxPaths {
                workspace_dir: &workspace_dir,
                in_dir: &in_dir,
                out_dir: &out_dir,
                proxy_socket_host_path: session.proxy_socket_host_path.as_deref(),
                models_yml_path: session.models_yml_path.as_deref(),
                mcp_json_path: session.mcp_json_path.as_deref(),
                mcp_config_yml_path: session.mcp_config_yml_path.as_deref(),
                skills_dir: skills_dir.as_deref(),
            },
        );
        let limits = self.config.resource_limits;
        let limits_report = layout.root.join("limits");
        let mut cmd = limits.wrap(cmd, &limits_report, &req.task_id.to_string());
        if let Some(stdin) = stdin {
            let stdin = memfd(c"factory-stdin", stdin.as_bytes())
                .map_err(|e| launch_err(format!("failed to stage sandbox stdin: {e}"), true))?;
            cmd.stdin(stdin);
        }
        self.config.hardening.attach_filter(&mut cmd)?;

        let captured = run_bwrap_and_capture(
            &mut cmd,
            max_output_bytes,
            StdoutMode::from_command(&req.command),
            &mut session,
            deadline,
            cancel.clone(),
            DiskQuotaDirs {
                workspace_dir: &workspace_dir,
                out_dir: &out_dir,
            },
            output,
            trace,
        )
        .await?;
        limits
            .check(
                &limits_report,
                captured.exit_code,
                &captured.stdout,
                &captured.stderr,
            )
            .map_err(|e| {
                with_grant_spend(e, captured.usage_snapshot.as_ref(), &session)
                    .with_side_effect_started()
            })?;
        finish_after_capture(PostCapture {
            req: &req,
            workspace_dir: &workspace_dir,
            out_dir: &out_dir,
            remote_guard: &self.config.remote_guard,
            deadline,
            cancel: &cancel,
            forge: self.config.forge.as_ref(),
            captured,
            session: &session,
            trace,
        })
        .await
    }
}

impl BubblewrapRunner {
    /// Host git authenticates a connected repository with a read-only,
    /// single-repository token that is revoked right after checkout; the
    /// sandbox never sees it.
    async fn checkout(
        &self,
        req: &HarnessRequest,
        layout: &ScratchLayout,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(), HarnessError> {
        with_repository_token(
            self.config.forge.as_ref(),
            req.repository.as_ref(),
            TokenScope::Read,
            deadline,
            cancel,
            &std::sync::atomic::AtomicBool::new(false),
            |auth| async move {
                prepare_sandbox_dirs_and_checkout(
                    req,
                    layout,
                    auth.as_ref(),
                    &self.config.remote_guard,
                    &CheckoutPolicy {
                        deadline,
                        max_bytes: self.config.max_checkout_bytes,
                        mirror: self.config.mirror_dir.as_deref().map(|root| MirrorSource {
                            root,
                            tenant: req.tenant_id,
                            max_total_bytes: self.config.max_mirror_total_bytes,
                            max_total_bytes_all_tenants: self
                                .config
                                .max_mirror_total_bytes_all_tenants,
                            mirror_max_age: self.config.mirror_max_age,
                        }),
                    },
                )
                .await
            },
        )
        .await
    }

    async fn execute_git_publish(
        &self,
        req: &HarnessRequest,
        workspace_dir: &Path,
        deadline: Instant,
        cancel: CancellationToken,
        trace: &TraceSink,
    ) -> Result<TaskOutcome, HarnessError> {
        if req.publish_revision_ref.is_none() {
            return Err(launch_err(
                "git_publish requires publish_revision_ref",
                false,
            ));
        }
        let publication = Publication {
            req,
            workspace_dir,
            forge: self.config.forge.as_ref(),
            remote_guard: &self.config.remote_guard,
            trace,
        };
        let published = publication.run(deadline, &cancel).await?;
        Ok(TaskOutcome {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            cost_usd: None,
            structured_output: None,
            collected_artifacts: Vec::new(),
            published_revision: published.revision,
            change_request_url: published.change_request_url,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }

    /// Defence in depth: also scrub configured/env provider keys from
    /// captured output. Forge tokens never enter the sandbox.
    pub(super) fn add_own_redaction_secrets(&self, redaction_secrets: &mut Vec<String>) {
        if let Some(providers) = &self.config.proxy_providers {
            for provider in providers {
                push_unique_secrets(redaction_secrets, provider.secret_values());
            }
        }
        let env_secrets = self.env_secret_values.iter();
        push_unique_secrets(
            redaction_secrets,
            env_secrets.map(|v| v.expose_secret().to_owned()),
        );
    }
}

async fn prepare_sandbox_dirs_and_checkout(
    req: &HarnessRequest,
    layout: &ScratchLayout,
    git_auth: Option<&GitAuth>,
    remote_guard: &RemoteGuard,
    policy: &CheckoutPolicy<'_>,
) -> Result<(), HarnessError> {
    // Directory creation + input-file writes are blocking FS I/O: run them
    // on the blocking pool, not a Tokio worker.
    let out_dir = layout.out_dir.clone();
    let in_dir = layout.in_dir.clone();
    let in_dir_for_dirs = in_dir.clone();
    tokio::task::spawn_blocking(move || {
        for (dir, label) in [(&out_dir, "/out"), (&in_dir_for_dirs, "/in")] {
            std::fs::create_dir_all(dir)
                .map_err(|e| ws_err(format!("failed to create {label} dir: {e}"), true))?;
        }
        Ok::<_, HarnessError>(())
    })
    .await
    .map_err(|e| ws_err(format!("failed to create sandbox dirs: {e}"), true))??;
    git::checkout_revision(
        &req.repo_url,
        &req.input_commit,
        req.input_ref.as_deref(),
        &layout.workspace_dir,
        git_auth,
        remote_guard,
        policy,
    )
    .await?;
    if !req.input_files.is_empty() {
        let in_dir = in_dir.clone();
        let files = req
            .input_files
            .iter()
            .map(|(rel, body)| (rel.clone(), body.clone()))
            .collect::<Vec<_>>();
        tokio::task::spawn_blocking(move || {
            for (rel_path, body) in &files {
                write_input_file(&in_dir, rel_path, body)
                    .map_err(|e| ws_err(format!("failed to write input file: {e}"), true))?;
            }
            Ok::<_, HarnessError>(())
        })
        .await
        .map_err(|e| ws_err(format!("failed to write input files: {e}"), true))??;
    }
    if !req.skills.is_empty() {
        // Skill names are validated at skill creation (single safe path
        // component); re-check here so a name can never escape the
        // skills dir even if a future caller bypasses that validation.
        let skills_dir = layout.root.join("skills");
        let skills = req.skills.clone();
        tokio::task::spawn_blocking(move || {
            for skill in &skills {
                let name = std::path::Path::new(&skill.name);
                let mut components = name.components();
                let single_normal =
                    matches!(components.next(), Some(std::path::Component::Normal(_)))
                        && components.next().is_none();
                if !single_normal {
                    return Err(ws_err(format!("unsafe skill name `{}`", skill.name), true));
                }
                let dir = skills_dir.join(&skill.name);
                std::fs::create_dir_all(&dir)
                    .map_err(|e| ws_err(format!("failed to create skill dir: {e}"), true))?;
                std::fs::write(dir.join("SKILL.md"), &skill.skill_md)
                    .map_err(|e| ws_err(format!("failed to write skill file: {e}"), true))?;
            }
            Ok::<_, HarnessError>(())
        })
        .await
        .map_err(|e| ws_err(format!("failed to write skill files: {e}"), true))??;
    }
    Ok(())
}

fn create_scratch() -> Result<tempfile::TempDir, HarnessError> {
    tempfile::Builder::new()
        .prefix(SCRATCH_PREFIX)
        .tempdir()
        .map_err(|e| ws_err(format!("failed to create scratch dir: {e}"), true))
}

/// Locks a freshly created scratch dir. The directory is new, so the
/// lock cannot be contended; any failure is a workspace error.
fn lock_scratch(path: &Path) -> Result<File, HarnessError> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.join(SCRATCH_LOCK_FILE))
        .map_err(|e| ws_err(format!("failed to lock scratch dir: {e}"), true))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(error) => Err(ws_err(format!("failed to lock scratch dir: {error}"), true)),
    }
}

/// Removes scratch leftovers in `TMPDIR` from a previous worker that was
/// killed mid-task. A scratch dir whose lock is held by a live worker is
/// kept; every other `factory-scratch-*` dir is deleted while holding
/// its lock. Best effort: failures are logged, never propagated.
pub fn sweep_scratch_leftovers() {
    sweep_scratch_leftovers_in(&std::env::temp_dir());
}

fn sweep_scratch_leftovers_in(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir()
            || !entry
                .file_name()
                .to_string_lossy()
                .starts_with(SCRATCH_PREFIX)
        {
            continue;
        }
        let lock = match File::options()
            .truncate(false)
            .write(true)
            .open(path.join(SCRATCH_LOCK_FILE))
        {
            Ok(file) => match file.try_lock() {
                Ok(()) => Some(file),
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Error(error)) => {
                    tracing::warn!(%error, path = %path.display(), "cannot lock scratch dir for sweep");
                    continue;
                }
            },
            // No lock file: no live worker created one, so this is a
            // leftover (or a dir abandoned before its lock was created).
            Err(_) => None,
        };
        // `_lock` is held across the delete.
        let _lock = lock;
        if let Err(error) = remove_tree_best_effort(&path) {
            tracing::warn!(%error, path = %path.display(), "cannot sweep leftover scratch dir");
        }
    }
}

/// Delete a scratch dir, retrying once after making read-only dirs
/// writable. A sandbox can leave directories without the write bit
/// (e.g. Go's module cache), which a non-root worker cannot delete;
/// `TempDir::drop` ignores that failure and silently leaks the tree
/// until the disk fills. Log what still cannot be removed.
fn close_scratch(scratch: tempfile::TempDir) {
    let path = scratch.path().to_path_buf();
    if scratch.close().is_err()
        && let Err(error) = remove_tree_best_effort(&path)
    {
        tracing::warn!(path = %path.display(), %error, "failed to remove scratch dir");
    }
}

fn remove_tree_best_effort(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            make_dirs_writable(path);
            match std::fs::remove_dir_all(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        }
    }
}

/// Add `u+rwx` to every real directory under `root`, never following
/// symlinks (so a symlink cannot redirect the chmod outside scratch).
/// Best-effort: a chmod that fails here surfaces as a logged failure
/// from the caller's `remove_dir_all` retry.
fn make_dirs_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(metadata) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let mode = metadata.permissions().mode();
        if mode & 0o700 != 0o700 {
            drop(std::fs::set_permissions(
                &dir,
                std::fs::Permissions::from_mode(mode | 0o700),
            ));
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            stack.extend(entries.flatten().map(|entry| entry.path()));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::BubblewrapConfig;
    use factory_core::ids::CommitSha;
    use factory_core::model::{HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode};
    use std::fs;
    use std::path::PathBuf;

    #[tokio::test]
    async fn git_publish_runs_host_side_without_spawning_bwrap() {
        use factory_core::ports::HarnessRunner as _;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let sh_git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(&src)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        sh_git(&["init", "-q", "-b", "main", "."]);
        sh_git(&["config", "user.email", "a@b"]);
        sh_git(&["config", "user.name", "t"]);
        fs::write(src.join("f.txt"), "hello\n").unwrap();
        sh_git(&["add", "."]);
        sh_git(&["commit", "-qm", "init"]);
        let head_sha = sh_git(&["rev-parse", "HEAD"]).trim().to_owned();

        let runner = super::BubblewrapRunner::new(BubblewrapConfig {
            bwrap_bin: PathBuf::from("/nonexistent/bwrap"),
            ..BubblewrapConfig::default()
        });
        let run_id = factory_core::ids::RunId::new();
        let target_ref = format!("refs/heads/factory/{run_id}");
        let req = HarnessRequest {
            run_id,
            task_id: factory_core::ids::TaskId::new(),
            tenant_id: uuid::Uuid::nil(),
            external_id: factory_core::ids::ExternalExecutionId::parse("publish-test").unwrap(),
            repo_url: src.to_string_lossy().into_owned(),
            repository: None,
            requested_by: "alice".to_owned(),
            work_origin: None,
            base_commit: CommitSha::parse(&head_sha).unwrap(),
            input_commit: CommitSha::parse(&head_sha).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::GitPublish,
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: Some(target_ref.clone()),
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let outcome = runner
            .execute(
                req.clone(),
                deadline,
                tokio_util::sync::CancellationToken::new(),
                factory_core::model::OutputSink::discard(),
                factory_core::trace::TraceSink::discard(),
            )
            .await
            .unwrap();
        assert_eq!(outcome.exit_code, 0);
        let published = outcome.published_revision.unwrap();
        assert_eq!(published.revision_ref, target_ref);
        assert_eq!(published.commit.as_str(), head_sha);
        assert_eq!(sh_git(&["rev-parse", &target_ref]).trim(), head_sha);

        // With a change request and no diff against base, `git_publish` fails
        // before pushing, so `side_effect_started` stays false (#430).
        let pr_run_id = factory_core::ids::RunId::new();
        let mut pr_req = req;
        pr_req.run_id = pr_run_id;
        pr_req.publish_revision_ref = Some(format!("refs/heads/factory/{pr_run_id}"));
        pr_req.change_request = Some(
            factory_core::forge::ChangeRequestInput::new(
                format!("factory/{pr_run_id}"),
                "main".to_owned(),
                "PR title".to_owned(),
                "PR body".to_owned(),
            )
            .unwrap(),
        );
        let err = runner
            .execute(
                pr_req,
                deadline,
                tokio_util::sync::CancellationToken::new(),
                factory_core::model::OutputSink::discard(),
                factory_core::trace::TraceSink::discard(),
            )
            .await
            .unwrap_err();
        assert!(!err.side_effect_started, "{err}");
    }

    #[test]
    fn close_scratch_removes_read_only_dirs() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = tempfile::tempdir().unwrap();
        let read_only = scratch.path().join("ro");
        fs::create_dir_all(&read_only).unwrap();
        fs::write(read_only.join("f"), "x").unwrap();
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o555)).unwrap();
        let path = scratch.path().to_path_buf();
        super::close_scratch(scratch);
        assert!(!path.exists());
    }

    #[test]
    fn sweep_removes_unlocked_leftover_scratch_and_keeps_locked() {
        let tmp = tempfile::tempdir().unwrap();
        // A leftover from a killed worker: prefixed dir, lock file present
        // but not held by anyone.
        let leftover = tmp.path().join("factory-scratch-leftover");
        fs::create_dir_all(leftover.join("workspace")).unwrap();
        fs::write(leftover.join("workspace/file"), "data").unwrap();
        fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(leftover.join(super::SCRATCH_LOCK_FILE))
            .unwrap();
        // A scratch dir of a live worker: its lock is held.
        let live = tmp.path().join("factory-scratch-live");
        fs::create_dir_all(&live).unwrap();
        let held = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(live.join(super::SCRATCH_LOCK_FILE))
            .unwrap();
        held.try_lock().unwrap();
        // A non-scratch dir must be untouched.
        let other = tmp.path().join("unrelated");
        fs::create_dir_all(&other).unwrap();

        super::sweep_scratch_leftovers_in(tmp.path());

        assert!(!leftover.exists());
        assert!(live.exists());
        assert!(other.exists());
    }

    #[test]
    fn debug_redacts_env_provider_keys() {
        let mut runner = super::BubblewrapRunner::new(BubblewrapConfig::default());
        runner.env_secret_values = vec!["canary-provider-key".into()];
        assert!(!format!("{runner:?}").contains("canary-provider-key"));
    }
}
