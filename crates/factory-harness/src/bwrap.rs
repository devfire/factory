use crate::git;
use crate::omp::{build_omp_yolo_argv, parse_omp_json_stdout};
use crate::path::{read_bounded_artifact, write_input_file};
use async_trait::async_trait;
use factory_core::error::HarnessError;
use factory_core::ids::ExternalExecutionId;
use factory_core::model::{
    ExternalExecutionState, HarnessCommand, HarnessRequest, MAX_ARTIFACT_BYTES, NetworkAccess,
    TaskOutcome, WorkspaceMode,
};
use factory_core::ports::HarnessRunner;
use std::path::PathBuf;
use std::process::Stdio;
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Maximum captured stdout/stderr bytes per stream (4 MiB).
const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
const OMP_SANDBOX_PATH: &str = "/opt/factory/bin/omp";

/// Configuration for the Bubblewrap (`bwrap`) sandbox harness.
#[derive(Debug, Clone)]
pub struct BubblewrapConfig {
    pub bwrap_bin: PathBuf,
    pub omp_bin: PathBuf,
    /// Host environment variable names explicitly forwarded when `NetworkAccess::Enabled`.
    pub passthrough_env_vars: Vec<String>,
}

impl Default for BubblewrapConfig {
    fn default() -> Self {
        let default_omp = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/bin/omp"))
            .unwrap_or_else(|| PathBuf::from("/usr/local/bin/omp"));
        Self {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            omp_bin: default_omp,
            passthrough_env_vars: vec![
                "ANTHROPIC_API_KEY".to_owned(),
                "OPENAI_API_KEY".to_owned(),
                "GEMINI_API_KEY".to_owned(),
                "OMP_API_KEY".to_owned(),
                "OPENROUTER_API_KEY".to_owned(),
            ],
        }
    }
}

/// Bubblewrap-based `HarnessRunner` executing `omp` YOLO and verification commands
/// in unprivileged Linux namespaces with `--die-with-parent`.
#[derive(Debug, Clone)]
pub struct BubblewrapRunner {
    config: BubblewrapConfig,
}

impl BubblewrapRunner {
    #[must_use]
    pub const fn new(config: BubblewrapConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl HarnessRunner for BubblewrapRunner {
    async fn execute(
        &self,
        req: HarnessRequest,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        let scratch = tempdir().map_err(|e| HarnessError::WorkspaceFailed {
            message: format!("failed to create scratch dir: {e}"),
            retryable: true,
        })?;
        let workspace_dir = scratch.path().join("workspace");
        let out_dir = scratch.path().join("out");
        let in_dir = scratch.path().join("in");

        std::fs::create_dir_all(&out_dir).map_err(|e| HarnessError::WorkspaceFailed {
            message: format!("failed to create /out dir: {e}"),
            retryable: true,
        })?;
        std::fs::create_dir_all(&in_dir).map_err(|e| HarnessError::WorkspaceFailed {
            message: format!("failed to create /in dir: {e}"),
            retryable: true,
        })?;

        git::checkout_revision(&req.repo_url, &req.input_commit_or_ref, &workspace_dir).await?;

        for (rel_path, body) in &req.input_files {
            write_input_file(&in_dir, rel_path, body)?;
        }

        let inner_argv = match &req.command {
            HarnessCommand::OmpYolo {
                prompt,
                model,
                max_cost_usd,
                max_time,
                output_schema,
            } => build_omp_yolo_argv(
                OMP_SANDBOX_PATH,
                prompt,
                model.as_deref(),
                *max_cost_usd,
                *max_time,
                output_schema.as_deref(),
            ),
            HarnessCommand::Command { argv } => {
                if argv.is_empty() {
                    return Err(HarnessError::LaunchFailed {
                        message: "empty command argv".to_owned(),
                        retryable: false,
                    });
                }
                argv.clone()
            }
        };

        let mut cmd = Command::new(&self.config.bwrap_bin);
        cmd.args([
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/etc",
            "/etc",
        ]);
        if PathBuf::from("/lib64").exists() {
            cmd.args(["--ro-bind", "/lib64", "/lib64"]);
        }
        // /etc/resolv.conf is commonly a symlink into /run (systemd-resolved
        // stub); bind its target too or DNS resolution fails in the sandbox.
        if let Ok(target) = std::fs::canonicalize("/etc/resolv.conf")
            && target.as_os_str() != std::ffi::OsStr::new("/etc/resolv.conf")
            && let Some(target_str) = target.to_str()
        {
            cmd.args(["--ro-bind", target_str, target_str]);
        }
        if matches!(req.command, HarnessCommand::OmpYolo { .. }) {
            cmd.arg("--ro-bind")
                .arg(&self.config.omp_bin)
                .arg(OMP_SANDBOX_PATH);
        }

        // Verify (Command) steps run the principal-supplied verify command,
        // which commonly needs the host Rust toolchain (cargo/rustc are
        // rustup shims under ~/.cargo with toolchains in ~/.rustup).
        let is_command = matches!(req.command, HarnessCommand::Command { .. });
        let host_home = std::env::var_os("HOME").map(PathBuf::from);
        let cargo_bind = if is_command {
            host_home.as_ref().map(|h| h.join(".cargo")).filter(|p| p.is_dir())
        } else {
            None
        };
        let rustup_bind = if is_command {
            host_home.as_ref().map(|h| h.join(".rustup")).filter(|p| p.is_dir())
        } else {
            None
        };
        let path_env = if cargo_bind.is_some() {
            "/home/sandbox/.cargo/bin:/opt/factory/bin:/usr/bin:/bin"
        } else {
            "/opt/factory/bin:/usr/bin:/bin"
        };

        let ws_bind_flag = match req.workspace_mode {
            WorkspaceMode::ReadOnly => "--ro-bind",
            WorkspaceMode::WritableWorktree => "--bind",
        };
        cmd.arg(ws_bind_flag).arg(&workspace_dir).arg("/workspace");
        cmd.arg("--ro-bind").arg(&in_dir).arg("/in");
        cmd.arg("--bind").arg(&out_dir).arg("/out");

        cmd.args([
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/home/sandbox",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--chdir",
            "/workspace",
            "--setenv",
            "HOME",
            "/home/sandbox",
            "--setenv",
            "PATH",
            path_env,
        ]);
        if let Some(cargo_dir) = &cargo_bind {
            cmd.arg("--bind").arg(cargo_dir).arg("/home/sandbox/.cargo");
        }
        if let Some(rustup_dir) = &rustup_bind {
            cmd.arg("--bind").arg(rustup_dir).arg("/home/sandbox/.rustup");
        }

        match req.network_access {
            NetworkAccess::Disabled => {
                cmd.arg("--unshare-net");
            }
            NetworkAccess::Enabled => {
                for var in &self.config.passthrough_env_vars {
                    if let Ok(val) = std::env::var(var) {
                        cmd.args(["--setenv", var, &val]);
                    }
                }
            }
        }

        cmd.arg("--");
        cmd.args(&inner_argv);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| HarnessError::LaunchFailed {
            message: format!("failed to spawn bwrap: {e}"),
            retryable: true,
        })?;

        let stdout_handle = child.stdout.take();
        let stderr_handle = child.stderr.take();
        let stdout_task = tokio::spawn(async move {
            match stdout_handle {
                Some(r) => read_bounded_stream(r, MAX_STREAM_BYTES).await,
                None => Ok(Vec::new()),
            }
        });
        let stderr_task = tokio::spawn(async move {
            match stderr_handle {
                Some(r) => read_bounded_stream(r, MAX_STREAM_BYTES).await,
                None => Ok(Vec::new()),
            }
        });

        let status = tokio::select! {
            () = cancel.cancelled() => {
                kill_and_reap(&mut child).await;
                return Err(HarnessError::Cancelled);
            }
            () = tokio::time::sleep_until(deadline) => {
                kill_and_reap(&mut child).await;
                return Err(HarnessError::Timeout);
            }
            wait_res = child.wait() => {
                wait_res.map_err(|e| HarnessError::LaunchFailed {
                    message: format!("failed waiting for bwrap child: {e}"),
                    retryable: true,
                })?
            }
        };

        let stdout_bytes = stdout_task.await.map_err(|e| HarnessError::LaunchFailed {
            message: format!("stdout task failed: {e}"),
            retryable: false,
        })??;
        let stderr_bytes = stderr_task.await.map_err(|e| HarnessError::LaunchFailed {
            message: format!("stderr task failed: {e}"),
            retryable: false,
        })??;

        let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
        let exit_code = status.code().unwrap_or(1);

        let (cost_usd, structured_output) = match req.command {
            HarnessCommand::OmpYolo { .. } => parse_omp_json_stdout(&stdout),
            HarnessCommand::Command { .. } => (None, None),
        };

        let mut collected_artifacts = Vec::new();
        if exit_code == 0 {
            for rel_path in &req.expected_output_artifacts {
                let body = read_bounded_artifact(&out_dir, rel_path, MAX_ARTIFACT_BYTES)?;
                collected_artifacts.push((rel_path.clone(), body));
            }
        }

        let (output_revision_ref, output_commit_sha) = if exit_code == 0
            && matches!(req.workspace_mode, WorkspaceMode::WritableWorktree)
        {
            if let Some(target_ref) = &req.publish_revision_ref {
                let sha = git::publish_revision(
                    &workspace_dir,
                    target_ref,
                    &format!("factory: run {} task {}", req.run_id, req.task_id),
                )
                .await?;
                (Some(target_ref.clone()), Some(sha))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        Ok(TaskOutcome {
            exit_code,
            stdout,
            stderr,
            cost_usd,
            structured_output,
            collected_artifacts,
            output_revision_ref,
            output_commit_sha,
        })
    }

    async fn inspect(
        &self,
        _external_id: &ExternalExecutionId,
    ) -> Result<Option<ExternalExecutionState>, HarnessError> {
        // With bwrap --die-with-parent, child sandboxes do not outlive a crashed worker.
        Ok(None)
    }

    async fn cleanup(&self, _external_id: &ExternalExecutionId) -> Result<(), HarnessError> {
        Ok(())
    }

    async fn list_managed(&self) -> Result<Vec<ExternalExecutionState>, HarnessError> {
        Ok(Vec::new())
    }
}

async fn kill_and_reap(child: &mut tokio::process::Child) {
    if let Err(err) = child.kill().await {
        tracing::warn!(error = %err, "failed to kill bwrap child process");
    }
    if let Err(err) = child.wait().await {
        tracing::warn!(error = %err, "failed to reap bwrap child process");
    }
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, HarnessError> {
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .await
        .map_err(|e| HarnessError::LaunchFailed {
            message: format!("failed reading harness stream: {e}"),
            retryable: false,
        })?;
    if buf.len() > max_bytes {
        return Err(HarnessError::OutputTooLarge { max_bytes });
    }
    Ok(buf)
}
