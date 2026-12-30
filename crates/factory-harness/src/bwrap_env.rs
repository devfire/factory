use std::collections::BTreeMap;
use tokio::process::Command;

const MAX_ENV_VARS: usize = 64;
const MAX_ENV_KEY_LEN: usize = 128;
const MAX_ENV_VALUE_LEN: usize = 4_096;

/// Returns `true` for environment variables owned by Factory inside Bubblewrap.
///
/// Workflow `command.env` entries for these variables are never forwarded so
/// workflow configuration cannot override sandbox paths or redirect/bypass
/// proxy controls (whether network access is enabled or disabled).
pub(crate) fn is_factory_controlled_env(name: &str) -> bool {
    matches!(name, "HOME" | "PATH")
        || name.eq_ignore_ascii_case("HTTP_PROXY")
        || name.eq_ignore_ascii_case("HTTPS_PROXY")
        || name.eq_ignore_ascii_case("NO_PROXY")
        || name.eq_ignore_ascii_case("ALL_PROXY")
}

/// Defence-in-depth validation of `HarnessCommand::Command { env }` before
/// spawning `bwrap`, in case a caller constructed `HarnessRequest` directly.
pub(crate) fn validate_runtime_env(env: &BTreeMap<String, String>) -> Result<(), String> {
    if env.len() > MAX_ENV_VARS {
        return Err(format!(
            "command env defines {} entries (maximum {MAX_ENV_VARS})",
            env.len()
        ));
    }
    for (key, value) in env {
        let mut bytes = key.bytes();
        let valid_name = bytes.next().is_some_and(|first| {
            key.len() <= MAX_ENV_KEY_LEN
                && (first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        if !valid_name {
            return Err(format!("invalid command env variable name `{key}`"));
        }
        if value.len() > MAX_ENV_VALUE_LEN || value.contains('\0') {
            return Err(format!("invalid command env value for `{key}`"));
        }
    }
    Ok(())
}

/// Emits `--setenv <key> <value>` arguments for non-reserved workflow env vars
/// in deterministic `BTreeMap` key order. Must be called after `--clearenv`
/// and before Factory-controlled `--setenv` arguments.
pub(crate) fn apply_command_env(cmd: &mut Command, env: &BTreeMap<String, String>) {
    for (key, value) in env {
        if !is_factory_controlled_env(key) {
            cmd.arg("--setenv").arg(key).arg(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bwrap::{BubblewrapConfig, SandboxPaths, build_bwrap_command};
    use factory_core::ids::{ExternalExecutionId, RunId, TaskId};
    use factory_core::model::{HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode};
    use std::path::Path;

    #[test]
    fn bwrap_command_applies_env_after_clearenv_with_factory_precedence() {
        let env = BTreeMap::from([
            ("PYTHONPATH".to_owned(), "src".to_owned()),
            ("HTTP_PROXY".to_owned(), "http://evil:8080".to_owned()),
            ("https_proxy".to_owned(), "http://evil:8080".to_owned()),
            ("NO_PROXY".to_owned(), "*".to_owned()),
            ("no_proxy".to_owned(), "*".to_owned()),
            ("ALL_PROXY".to_owned(), "socks5://evil:1080".to_owned()),
            ("HOME".to_owned(), "/evil".to_owned()),
            ("PATH".to_owned(), "/evil".to_owned()),
        ]);
        let req = HarnessRequest {
            run_id: RunId::new(),
            task_id: TaskId::new(),
            tenant_id: uuid::Uuid::nil(),
            external_id: ExternalExecutionId::parse("test-env").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository: None,
            requested_by: "alice".to_owned(),
            work_origin: None,
            base_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::Command {
                argv: vec!["python3".to_owned(), "-m".to_owned(), "unittest".to_owned()],
                env,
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
            &["python3".to_owned(), "-m".to_owned(), "unittest".to_owned()],
            SandboxPaths {
                skills_dir: None,
                workspace_dir: Path::new("/tmp/ws"),
                in_dir: Path::new("/tmp/in"),
                out_dir: Path::new("/tmp/out"),
                proxy_socket_host_path: Some(Path::new("/tmp/proxy.sock")),
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
            },
        );
        let args: Vec<&str> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_str().unwrap())
            .collect();
        let clearenv_idx = args.iter().position(|a| *a == "--clearenv").unwrap();
        let pythonpath_idx = args
            .windows(3)
            .position(|w| w == ["--setenv", "PYTHONPATH", "src"])
            .expect("PYTHONPATH setenv missing");
        assert!(pythonpath_idx > clearenv_idx);
        for forbidden in ["http://evil:8080", "socks5://evil:1080", "*", "/evil"] {
            assert!(
                !args.contains(&forbidden),
                "factory-controlled env was overridden with {forbidden}: {args:?}"
            );
        }
        assert!(
            args.windows(3)
                .any(|w| w == ["--setenv", "HTTP_PROXY", "http://127.0.0.1:43117"])
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--setenv", "NO_PROXY", "127.0.0.1,localhost"])
        );
        assert!(
            validate_runtime_env(&BTreeMap::from([("BAD=K".to_owned(), "v".to_owned())])).is_err()
        );
    }
}
