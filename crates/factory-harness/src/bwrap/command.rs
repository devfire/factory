use super::config::{BubblewrapConfig, toolchain_binds};
use super::hardening::SandboxHardening;
use super::{
    BRIDGE_SANDBOX_PATH, OMP_SANDBOX_PATH, PROXY_SOCKET_SANDBOX_PATH, SANDBOX_PROXY_PORT,
    launch_err,
};
use crate::omp::build_omp_yolo_argv;
use factory_core::error::HarnessError;
use factory_core::model::{
    HarnessCommand, HarnessRequest, NetworkAccess, OutputByteLimit, WorkspaceMode,
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

#[derive(Clone, Copy)]
pub(crate) struct SandboxPaths<'a> {
    pub(crate) workspace_dir: &'a Path,
    pub(crate) in_dir: &'a Path,
    pub(crate) out_dir: &'a Path,
    pub(crate) proxy_socket_host_path: Option<&'a Path>,
    pub(crate) models_yml_path: Option<&'a Path>,
    pub(crate) mcp_json_path: Option<&'a Path>,
    pub(crate) mcp_config_yml_path: Option<&'a Path>,
    pub(crate) skills_dir: Option<&'a Path>,
}

/// Applies the fixed sandbox base arguments (tmpfs mounts, namespaces,
/// capability drop, working directory, and `HOME`/`PATH`), the `hardening`
/// arguments, plus any toolchain binds to `cmd`.
pub(super) fn apply_sandbox_base_args(
    cmd: &mut Command,
    path_env: &str,
    toolchain_binds: &[(&'static str, PathBuf, &'static str)],
    hardening: SandboxHardening,
) {
    // bwrap 0.11.1: `--size` takes a plain byte count before the next `--tmpfs`.
    cmd.args([
        "--size",
        "268435456", // 256 MiB
        "--tmpfs",
        "/tmp",
        "--size",
        "1073741824", // 1 GiB
        "--tmpfs",
        "/home/sandbox",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--cap-drop",
        "ALL",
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
    hardening.apply_args(cmd);
    if toolchain_binds
        .iter()
        .any(|(_, _, dst)| dst.starts_with("/home/sandbox/.cargo/"))
    {
        cmd.arg("--dir").arg("/home/sandbox/.cargo");
    }
    for (flag, src, dst) in toolchain_binds {
        cmd.arg(flag).arg(src).arg(dst);
    }
}

pub(crate) fn build_bwrap_command(
    config: &BubblewrapConfig,
    req: &HarnessRequest,
    inner_argv: &[String],
    paths: SandboxPaths<'_>,
) -> Command {
    let mut cmd = Command::new(&config.bwrap_bin);
    apply_base_bwrap_mounts(&mut cmd);
    if matches!(req.command, HarnessCommand::OmpYolo { .. }) {
        cmd.arg("--ro-bind")
            .arg(&config.omp_bin)
            .arg(OMP_SANDBOX_PATH);
    }

    let is_command = matches!(req.command, HarnessCommand::Command { .. });
    let toolchain_binds = toolchain_binds(config.toolchain_dir.as_deref(), is_command);
    let path_env = if toolchain_binds
        .iter()
        .any(|(_, _, dst)| *dst == "/home/sandbox/.cargo/bin")
    {
        "/home/sandbox/.cargo/bin:/opt/factory/bin:/usr/bin:/bin"
    } else {
        "/opt/factory/bin:/usr/bin:/bin"
    };

    let ws_bind_flag = match req.workspace_mode {
        WorkspaceMode::ReadOnly => "--ro-bind",
        WorkspaceMode::WritableWorktree => "--bind",
    };
    cmd.arg(ws_bind_flag)
        .arg(paths.workspace_dir)
        .arg("/workspace");
    cmd.arg("--ro-bind").arg(paths.in_dir).arg("/in");
    cmd.arg("--bind").arg(paths.out_dir).arg("/out");

    // Apply workflow command env after `--clearenv` and before Factory-controlled
    // variables (`HOME`, `PATH`, proxy env) so Factory precedence is guaranteed.
    if let HarnessCommand::Command { env, .. } = &req.command {
        crate::bwrap_env::apply_command_env(&mut cmd, env);
    }

    apply_sandbox_base_args(&mut cmd, path_env, &toolchain_binds, config.hardening);

    // The sandbox network namespace is always severed.
    cmd.arg("--unshare-net");
    let proxied = matches!(req.network_access, NetworkAccess::Enabled)
        && paths.proxy_socket_host_path.is_some();
    if proxied && let Some(socket_path) = paths.proxy_socket_host_path {
        apply_proxy_bwrap_args(&mut cmd, config, socket_path, paths.models_yml_path);
        if let Some(cfg) = paths.mcp_config_yml_path {
            cmd.arg("--dir").arg("/home/sandbox/.omp");
            cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
            cmd.arg("--ro-bind")
                .arg(cfg)
                .arg("/home/sandbox/.omp/agent/factory-mcp-config.yml");
        }
        if let Some(mcp) = paths.mcp_json_path {
            cmd.arg("--dir").arg("/home/sandbox/.omp");
            cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
            cmd.arg("--ro-bind")
                .arg(mcp)
                .arg("/home/sandbox/.omp/agent/mcp.json");
        }
    }
    if let Some(skills_dir) = paths.skills_dir {
        cmd.arg("--dir").arg("/home/sandbox/.omp");
        cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
        cmd.arg("--ro-bind")
            .arg(skills_dir)
            .arg("/home/sandbox/.omp/agent/skills");
    }

    cmd.arg("--");
    if proxied {
        cmd.arg(BRIDGE_SANDBOX_PATH);
        cmd.arg("--socket").arg(PROXY_SOCKET_SANDBOX_PATH);
        cmd.arg("--port").arg(SANDBOX_PROXY_PORT.to_string());
        cmd.arg("--");
    }
    cmd.args(inner_argv);
    // `kill_on_drop`: dropping `execute()` (e.g. caller timeout/cancel
    // racing away) must not orphan the `bwrap` subtree.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

pub(super) fn apply_base_bwrap_mounts(cmd: &mut Command) {
    // The host-side bwrap process itself must never inherit real provider keys.
    cmd.env_clear();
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
    ]);
    // Only the public CA bundle is exposed: never `/etc/ssl` as a whole,
    // which would also mount `/etc/ssl/private` inside the sandbox.
    for etc_entry in [
        "ssl/certs",
        "ssl/openssl.cnf",
        "ca-certificates",
        "resolv.conf",
        "nsswitch.conf",
        "hosts",
    ] {
        let src = format!("/etc/{etc_entry}");
        if Path::new(&src).exists() {
            cmd.arg("--ro-bind").arg(&src).arg(&src);
        }
    }
    if Path::new("/lib64").exists() {
        cmd.args(["--ro-bind", "/lib64", "/lib64"]);
    }
    // /etc/resolv.conf is commonly a symlink into /run (systemd-resolved stub).
    if let Ok(target) = std::fs::canonicalize("/etc/resolv.conf")
        && target.as_os_str() != std::ffi::OsStr::new("/etc/resolv.conf")
        && let Some(target_str) = target.to_str()
    {
        cmd.args(["--ro-bind", target_str, target_str]);
    }
}

pub(super) fn apply_proxy_bwrap_args(
    cmd: &mut Command,
    config: &BubblewrapConfig,
    socket_path: &Path,
    models_yml_path: Option<&Path>,
) {
    cmd.arg("--dir").arg("/home/sandbox/.factory");
    cmd.arg("--bind")
        .arg(socket_path)
        .arg(PROXY_SOCKET_SANDBOX_PATH);
    cmd.arg("--ro-bind")
        .arg(&config.bridge_bin)
        .arg(BRIDGE_SANDBOX_PATH);
    if let Some(models_path) = models_yml_path {
        cmd.arg("--dir").arg("/home/sandbox/.omp");
        cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
        cmd.arg("--ro-bind")
            .arg(models_path)
            .arg("/home/sandbox/.omp/agent/models.yml");
    }
    let proxy_env = format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}");
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        cmd.arg("--setenv").arg(var).arg(&proxy_env);
    }
    for var in ["NO_PROXY", "no_proxy"] {
        cmd.arg("--setenv").arg(var).arg("127.0.0.1,localhost");
    }
}

/// What to run inside the sandbox.
pub(super) struct SandboxCommand<'a> {
    pub(super) argv: Vec<String>,
    /// Content that must stay out of the host-visible `argv`.
    pub(super) stdin: Option<&'a str>,
    pub(super) max_output_bytes: OutputByteLimit,
}

pub(super) fn resolve_sandbox_command(
    req: &HarnessRequest,
) -> Result<SandboxCommand<'_>, HarnessError> {
    match &req.command {
        HarnessCommand::OmpYolo {
            prompt,
            model,
            max_cost_usd,
            max_time,
            output_schema,
            max_output_bytes,
            ..
        } => Ok(SandboxCommand {
            argv: build_omp_yolo_argv(
                OMP_SANDBOX_PATH,
                model,
                *max_cost_usd,
                *max_time,
                output_schema.as_deref(),
                &req.skills
                    .iter()
                    .map(|s| format!("/home/sandbox/.omp/agent/skills/{}/SKILL.md", s.name))
                    .collect::<Vec<_>>(),
                &req.mcp_servers
                    .iter()
                    .map(|s| s.name.clone())
                    .collect::<Vec<_>>(),
            ),
            stdin: Some(prompt),
            max_output_bytes: *max_output_bytes,
        }),
        HarnessCommand::Command {
            argv,
            env,
            max_output_bytes,
        } => {
            if argv.is_empty() {
                return Err(launch_err("empty command argv", false));
            }
            crate::bwrap_env::validate_runtime_env(env).map_err(|msg| launch_err(msg, false))?;
            Ok(SandboxCommand {
                argv: argv.clone(),
                stdin: None,
                max_output_bytes: *max_output_bytes,
            })
        }
        HarnessCommand::GitPublish => Err(launch_err(
            "git_publish must execute host-side, not inside sandbox",
            false,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{SandboxPaths, build_bwrap_command};
    use crate::BubblewrapConfig;
    use factory_core::model::{HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode};
    use std::path::Path;

    #[test]
    fn build_bwrap_command_severs_network_and_wraps_proxied_command() {
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("test-exec").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository: None,
            requested_by: "alice".to_owned(),
            work_origin: None,
            input_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::ReadOnly,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::Command {
                argv: vec!["cargo".to_owned(), "test".to_owned()],
                env: std::collections::BTreeMap::new(),
                max_output_bytes: factory_core::model::OutputByteLimit::try_new(4 * 1024 * 1024)
                    .unwrap(),
            },
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        let cmd = build_bwrap_command(
            &BubblewrapConfig::default(),
            &req,
            &["cargo".to_owned(), "test".to_owned()],
            SandboxPaths {
                workspace_dir: Path::new("/tmp/ws"),
                in_dir: Path::new("/tmp/in"),
                out_dir: Path::new("/tmp/out"),
                proxy_socket_host_path: Some(Path::new("/tmp/proxy.sock")),
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
                skills_dir: None,
            },
        );
        let args: Vec<&str> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_str().unwrap())
            .collect();
        assert!(args.contains(&"--clearenv"));
        // /etc/ssl is never bound whole (that would expose /etc/ssl/private);
        // only the public CA bundle files are.
        assert!(
            !args.contains(&"/etc/ssl"),
            "whole /etc/ssl bound: {args:?}"
        );
        if Path::new("/etc/ssl/certs").exists() {
            assert!(
                args.windows(3)
                    .any(|w| w == ["--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs"]),
                "CA bundle not bound: {args:?}"
            );
        }
        assert!(args.contains(&"--unshare-net"));
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", "/tmp/ws", "/workspace"])
        );
        assert!(args.windows(3).any(|w| w
            == [
                "--bind",
                "/tmp/proxy.sock",
                "/home/sandbox/.factory/proxy.sock"
            ]));
        let tail: Vec<&str> = args
            .iter()
            .rev()
            .take(2)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        assert_eq!(tail, ["cargo", "test"]);
    }

    #[test]
    fn build_bwrap_command_kills_child_on_drop() {
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("test-exec").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository: None,
            requested_by: "alice".to_owned(),
            work_origin: None,
            input_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::ReadOnly,
            network_access: NetworkAccess::Disabled,
            command: HarnessCommand::Command {
                argv: vec!["true".to_owned()],
                env: std::collections::BTreeMap::new(),
                max_output_bytes: factory_core::model::OutputByteLimit::try_new(1024).unwrap(),
            },
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        let cmd = build_bwrap_command(
            &BubblewrapConfig::default(),
            &req,
            &["true".to_owned()],
            SandboxPaths {
                workspace_dir: Path::new("/tmp/ws"),
                in_dir: Path::new("/tmp/in"),
                out_dir: Path::new("/tmp/out"),
                proxy_socket_host_path: None,
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
                skills_dir: None,
            },
        );
        assert!(cmd.get_kill_on_drop());
    }

    #[test]
    fn resolve_sandbox_command_returns_error_on_git_publish() {
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("test-exec").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository: None,
            requested_by: "alice".to_owned(),
            work_origin: None,
            input_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::GitPublish,
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        assert!(super::resolve_sandbox_command(&req).is_err());
    }
}
