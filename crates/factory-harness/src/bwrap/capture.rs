mod streams;

#[cfg(test)]
use super::live::LiveTap;
use super::outcome::with_grant_spend;
use super::quota::{DiskQuotaDirs, next_check_delay, over_disk_quota, workspace_size};
use super::session::{ProxySession, revoke_and_snapshot};
use super::{SANDBOX_QUOTA_CHECK_INTERVAL, SANDBOX_WRITABLE_QUOTA_BYTES, launch_err, ws_err};
#[cfg(test)]
use crate::proxy::redact_secrets;
use factory_core::error::{HarnessError, HarnessErrorKind};
use factory_core::model::{CostUsd, HarnessCommand, OutputSink};
use factory_core::trace::TraceSink;
use streams::{finish_captured_output, join_tail_readers, spawn_output_readers, stop_readers};
#[cfg(test)]
use streams::{redaction_holdback, spawn_tail_reader};
use tokio::process::Command;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StdoutMode {
    Raw,
    OmpJsonStream,
}

impl StdoutMode {
    pub(super) const fn from_command(command: &HarnessCommand) -> Self {
        match command {
            HarnessCommand::OmpYolo { .. } => Self::OmpJsonStream,
            HarnessCommand::Command { .. } | HarnessCommand::GitPublish => Self::Raw,
        }
    }
}

pub(super) struct CapturedOutput {
    pub(super) exit_code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) omp_cost: Option<CostUsd>,
    pub(super) structured_output: Option<serde_json::Value>,
    pub(super) usage_snapshot: Option<crate::proxy::GrantUsageSnapshot>,
}

/// Revokes the session grant and attaches the proxy-observed spend
/// (aggregate and per-connection) to `error`, for every failure path
/// of `run_bwrap_and_capture` (issue #83).
pub(super) async fn revoked_spend_error(
    session: &mut ProxySession,
    error: HarnessError,
) -> HarnessError {
    let snapshot = revoke_and_snapshot(session.token_guard.take()).await;
    with_grant_spend(error, snapshot.as_ref(), session)
}

/// Consecutive quota checks that fail to measure the trees before the
/// run is killed for it (issue #532). One transient failure (a
/// directory replaced mid-walk) must not kill a healthy step; a tree
/// that stays unmeasurable for several checks in a row is a harness
/// error. The quota walk itself repairs owned mode-0000 directories
/// (see `dir_size_capped`), so this only fires for directories this
/// process cannot repair.
const MAX_CONSECUTIVE_QUOTA_MEASURE_ERRORS: u32 = 3;

// Each argument is a distinct input of the one launch, and its steps
// (spawn, drain, quota, parse) share the child's lifetime.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn run_bwrap_and_capture(
    cmd: &mut Command,
    max_output_bytes: factory_core::model::OutputByteLimit,
    stdout_mode: StdoutMode,
    session: &mut ProxySession,
    deadline: Instant,
    cancel: CancellationToken,
    quota_dirs: DiskQuotaDirs<'_>,
    output: &OutputSink,
    trace: &TraceSink,
) -> Result<CapturedOutput, HarnessError> {
    let workspace_dir = quota_dirs.workspace_dir;
    let out_dir = quota_dirs.out_dir;
    // Fail fast: never spawn `bwrap` if already cancelled/past deadline.
    // Every error below carries both aggregate and per-connection spend
    // (issue #83) so retries/catches/failures debit the ceiling ledger.
    if cancel.is_cancelled() {
        return Err(
            revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Cancelled)).await,
        );
    }
    if Instant::now() >= deadline {
        return Err(
            revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Timeout)).await,
        );
    }
    // Writable-disk quota baseline: `/workspace` growth is measured above
    // its pre-run checkout size; `/out` starts empty (quota = its total).
    // Measured on the blocking pool: the walk is filesystem I/O.
    // Without a baseline the quota cannot be enforced, so nothing is spawned.
    let workspace_baseline = match workspace_size(workspace_dir).await {
        Ok(size) => size,
        Err(e) => {
            let baseline_error = ws_err(
                format!("failed to measure the workspace for the disk quota: {e}"),
                true,
            );
            return Err(revoked_spend_error(session, baseline_error).await);
        }
    };
    let mut child = cmd
        .spawn()
        .map_err(|e| launch_err(format!("failed to spawn bwrap: {e}"), true))?;

    // Every failure once the child process has spawned may follow an
    // outside effect from the sandboxed command (#429).
    async {
        let (stdout_task, stderr_task) = spawn_output_readers(
            &mut child,
            max_output_bytes.get(),
            stdout_mode,
            &session.redaction_secrets,
            output,
            trace,
        );

        // Proxy-observed spend is carried on every failure path too, so a
        // timed-out/cancelled attempt still debits the run. The snapshot is
        // taken *after* revoking the grant (see `revoke_and_snapshot`).
        let mut next_quota_check = Instant::now();
        // The quota walk runs as a background task so a slow walk (a tree the
        // sandbox fills with tiny files) never delays cancel, the deadline, or
        // child-exit handling. The walk itself is entry-capped, so the task
        // always finishes in bounded time; it is aborted on every exit path.
        let mut quota_task: Option<tokio::task::JoinHandle<Result<bool, std::io::Error>>> = None;
        let mut quota_started: Option<Instant> = None;
        let mut consecutive_measure_errors: u32 = 0;
        let status = loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    kill_and_reap(&mut child).await;
                    if let Some(task) = quota_task.take() {
                        task.abort();
                    }
                    stop_readers(stdout_task, stderr_task).await;
                    return Err(
                        revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Cancelled)).await,
                    );
                }
                () = tokio::time::sleep_until(deadline) => {
                    kill_and_reap(&mut child).await;
                    if let Some(task) = quota_task.take() {
                        task.abort();
                    }
                    stop_readers(stdout_task, stderr_task).await;
                    return Err(
                        revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Timeout)).await,
                    );
                }
                () = tokio::time::sleep_until(next_quota_check) => {
                    // Start a check if none is running; a running check keeps
                    // being polled by the arm below, so cancel, the deadline,
                    // and child exit are never delayed by a walk.
                    if quota_task.is_none() {
                        quota_started = Some(Instant::now());
                        let workspace_dir = workspace_dir.to_path_buf();
                        let out_dir = out_dir.to_path_buf();
                        let child_pid = child.id();
                        quota_task = Some(tokio::spawn(async move {
                            over_disk_quota(&workspace_dir, &out_dir, workspace_baseline, child_pid)
                                .await
                        }));
                    }
                    next_quota_check = Instant::now() + SANDBOX_QUOTA_CHECK_INTERVAL;
                }
                check = async {
                    match quota_task.as_mut() {
                        Some(task) => Some(task.await),
                        None => std::future::pending().await,
                    }
                } => {
                    quota_task = None;
                    let check_started = quota_started.take().unwrap_or_else(Instant::now);
                    let check = match check {
                        Some(Ok(check)) => check,
                        Some(Err(join_error)) => Err(std::io::Error::other(format!(
                            "quota check task failed: {join_error}"
                        ))),
                        None => Ok(false),
                    };
                    match check {
                        Ok(false) => consecutive_measure_errors = 0,
                        Ok(true) => {
                            kill_and_reap(&mut child).await;
                            stop_readers(stdout_task, stderr_task).await;
                            let quota_error = HarnessError::new(HarnessErrorKind::WorkspaceFailed {
                                message: format!(
                                    "sandbox exceeded writable disk quota of {SANDBOX_WRITABLE_QUOTA_BYTES} bytes on /workspace or /out"
                                ),
                                retryable: false,
                            });
                            return Err(revoked_spend_error(session, quota_error).await);
                        }
                        Err(error) => {
                            // Unmeasurable is not over quota: an unreadable
                            // directory (a normal permission-error test) must
                            // not be reported, or retried, as a quota breach.
                            // A single failure is transient (the walk races
                            // with builds replacing directories); only
                            // several in a row kill the run.
                            consecutive_measure_errors =
                                consecutive_measure_errors.saturating_add(1);
                            if consecutive_measure_errors < MAX_CONSECUTIVE_QUOTA_MEASURE_ERRORS {
                                tracing::warn!(
                                    error = %error,
                                    consecutive_measure_errors,
                                    "sandbox disk usage could not be measured; continuing"
                                );
                            } else {
                                kill_and_reap(&mut child).await;
                                stop_readers(stdout_task, stderr_task).await;
                                let measure_error =
                                    HarnessError::new(HarnessErrorKind::WorkspaceFailed {
                                        message: format!(
                                            "sandbox disk usage could not be measured: {error}"
                                        ),
                                        retryable: false,
                                    });
                                return Err(revoked_spend_error(session, measure_error).await);
                            }
                        }
                    }
                    next_quota_check = Instant::now() + next_check_delay(check_started.elapsed());
                }
                wait_res = child.wait() => break wait_res,
            }
        };
        if let Some(task) = quota_task.take() {
            task.abort();
        }
        let status = match status {
            Ok(status) => status,
            Err(e) => {
                stop_readers(stdout_task, stderr_task).await;
                let wait_error = launch_err(format!("failed waiting for bwrap child: {e}"), true);
                return Err(revoked_spend_error(session, wait_error).await);
            }
        };
        let usage_snapshot = revoke_and_snapshot(session.token_guard.take()).await;
        let (stdout_capture, stderr_capture) = join_tail_readers(stdout_task, stderr_task)
            .await
            .map_err(|e| with_grant_spend(e, usage_snapshot.as_ref(), session))?;

        let (exit_code, stdout, stderr, omp_cost, structured_output) = finish_captured_output(
            status,
            stdout_capture,
            &stderr_capture,
            max_output_bytes,
            stdout_mode,
            &session.redaction_secrets,
        );

        Ok(CapturedOutput {
            exit_code,
            stdout,
            stderr,
            omp_cost,
            structured_output,
            usage_snapshot,
        })
    }
    .await
    .map_err(HarnessError::with_side_effect_started)
}

pub(super) async fn kill_and_reap(child: &mut tokio::process::Child) {
    if let Err(err) = child.kill().await {
        tracing::warn!(error = %err, "failed to kill bwrap child process");
    }
    if let Err(err) = child.wait().await {
        tracing::warn!(error = %err, "failed to reap bwrap child process");
    }
}

#[cfg(test)]
mod tests {
    fn no_tap() -> super::LiveTap {
        super::LiveTap::new(
            &factory_core::model::OutputSink::discard(),
            factory_core::model::ProcessStream::Stdout,
            &[],
        )
    }

    #[tokio::test]
    async fn unmeasurable_workspace_baseline_prevents_launch() {
        let root = tempfile::tempdir().unwrap();
        // A self-referential symlink cannot be listed, not even by root.
        let workspace_dir = root.path().join("workspace");
        std::os::unix::fs::symlink(&workspace_dir, &workspace_dir).unwrap();
        let launched = root.path().join("launched");
        let mut session = super::ProxySession {
            token_guard: None,
            redaction_secrets: Vec::new(),
            models_yml_path: None,
            mcp_json_path: None,
            mcp_config_yml_path: None,
            proxy_socket_host_path: None,
            scoped_providers: Vec::new(),
            scoped_connections: Vec::new(),
        };

        let result = super::run_bwrap_and_capture(
            tokio::process::Command::new("touch").arg(&launched),
            factory_core::model::OutputByteLimit::try_new(1024).unwrap(),
            super::StdoutMode::Raw,
            &mut session,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            tokio_util::sync::CancellationToken::new(),
            super::DiskQuotaDirs {
                workspace_dir: &workspace_dir,
                out_dir: root.path(),
            },
            &factory_core::model::OutputSink::discard(),
            &factory_core::trace::TraceSink::discard(),
        )
        .await;

        let err = result.err().unwrap();
        assert!(matches!(
            err.kind,
            factory_core::error::HarnessErrorKind::WorkspaceFailed { .. }
        ));
        assert!(!err.side_effect_started);
        assert!(!launched.exists());
    }

    /// Issue #532: a mode-0000 directory created inside the workspace
    /// must not kill a healthy step. The quota walk repairs the owned
    /// directory (owner read+execute) and keeps measuring.
    #[tokio::test]
    async fn mode_zero_directory_in_workspace_does_not_kill_healthy_step() {
        let root = tempfile::tempdir().unwrap();
        let mut session = super::ProxySession {
            token_guard: None,
            redaction_secrets: Vec::new(),
            models_yml_path: None,
            mcp_json_path: None,
            mcp_config_yml_path: None,
            proxy_socket_host_path: None,
            scoped_providers: Vec::new(),
            scoped_connections: Vec::new(),
        };

        let result = super::run_bwrap_and_capture(
            tokio::process::Command::new("sh")
                .args(["-c", "mkdir -m 0 d; sleep 2"])
                .current_dir(root.path()),
            factory_core::model::OutputByteLimit::try_new(1024).unwrap(),
            super::StdoutMode::Raw,
            &mut session,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            tokio_util::sync::CancellationToken::new(),
            super::DiskQuotaDirs {
                workspace_dir: root.path(),
                out_dir: root.path(),
            },
            &factory_core::model::OutputSink::discard(),
            &factory_core::trace::TraceSink::discard(),
        )
        .await;

        let captured = result.unwrap();
        assert_eq!(captured.exit_code, 0);
    }

    #[tokio::test]
    async fn a_tool_hanging_until_the_timeout_leaves_an_aborted_span() {
        let root = tempfile::tempdir().unwrap();
        let mut session = super::ProxySession {
            token_guard: None,
            redaction_secrets: Vec::new(),
            models_yml_path: None,
            mcp_json_path: None,
            mcp_config_yml_path: None,
            proxy_socket_host_path: None,
            scoped_providers: Vec::new(),
            scoped_connections: Vec::new(),
        };
        let (trace, mut spans) = factory_core::trace::TraceSink::channel(4);
        // The child `sleep` keeps stdout open after the kill, so the reader
        // has to be aborted.
        let script = r#"echo '{"type":"tool_execution_start","toolCallId":"a","toolName":"bash"}'; sleep 5; true"#;

        let result = super::run_bwrap_and_capture(
            tokio::process::Command::new("sh")
                .args(["-c", script])
                .stdout(std::process::Stdio::piped()),
            factory_core::model::OutputByteLimit::try_new(1024).unwrap(),
            super::StdoutMode::OmpJsonStream,
            &mut session,
            tokio::time::Instant::now() + std::time::Duration::from_millis(500),
            tokio_util::sync::CancellationToken::new(),
            super::DiskQuotaDirs {
                workspace_dir: root.path(),
                out_dir: root.path(),
            },
            &factory_core::model::OutputSink::discard(),
            &trace,
        )
        .await;

        let err = result.err().unwrap();
        assert!(matches!(
            err.kind,
            factory_core::error::HarnessErrorKind::Timeout
        ));
        assert!(err.side_effect_started);
        let span = spans.try_recv().unwrap();
        assert_eq!(span.status, factory_core::trace::SpanStatus::Aborted);
    }

    #[tokio::test]
    async fn spawn_tail_reader_retains_bounded_tail_and_extracts_omp_summary() {
        let ok = super::spawn_tail_reader(
            Some(std::io::Cursor::new(b"hello".to_vec())),
            5,
            0,
            super::StdoutMode::Raw,
            no_tap(),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ok.tail.bytes, b"hello");
        assert!(!ok.tail.truncated);

        let truncated = super::spawn_tail_reader(
            Some(std::io::Cursor::new(b"hello!".to_vec())),
            5,
            0,
            super::StdoutMode::Raw,
            no_tap(),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(truncated.tail.bytes, b"ello!");
        assert_eq!(truncated.tail.total_bytes, 6);
        assert!(truncated.tail.truncated);

        // Even when both the cost line and the final `agent_end` envelope exceed the
        // retained tail cap, draining the pipe extracts both cost_usd and yield output.
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": [
                {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "x".repeat(512)}]
                },
                {
                    "role": "toolResult",
                    "toolName": "yield",
                    "isError": false,
                    "details": {
                        "status": "success",
                        "data": {"verdict": "approved"}
                    }
                }
            ]
        });
        let stream = format!(
            "{{\"type\":\"message_end\",\"message\":{{\"role\":\"assistant\",\"usage\":{{\"cost\":{{\"total\":0.33}}}}}}}}\n{envelope}\n"
        );
        let captured = super::spawn_tail_reader(
            Some(std::io::Cursor::new(stream.as_bytes().to_vec())),
            128,
            0,
            super::StdoutMode::OmpJsonStream,
            no_tap(),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(captured.tail.truncated);
        assert!(captured.tail.bytes.len() <= 128);
        let summary = captured.omp_summary.unwrap();
        assert_eq!(
            summary.cost_usd,
            Some(factory_core::model::CostUsd::try_from_micros(330_000).unwrap())
        );
        assert_eq!(
            summary.structured_output,
            Some(serde_json::json!({"verdict": "approved"}))
        );
    }

    #[tokio::test]
    async fn stored_tail_redacts_secret_split_by_eviction() {
        let secret = "s3cr3t-value";
        let secrets = [secret.to_owned()];
        let holdback = super::redaction_holdback(&secrets);
        let stream = format!("0123456789{secret}tail");
        let captured = super::spawn_tail_reader(
            Some(std::io::Cursor::new(stream.into_bytes())),
            10,
            holdback,
            super::StdoutMode::Raw,
            no_tap(),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let redacted =
            super::redact_secrets(&String::from_utf8_lossy(&captured.tail.bytes), &secrets);
        assert!(redacted.contains("[REDACTED]"));
        let stored = factory_core::text::tail_bytes(&redacted, 10);
        assert!(
            !stored.contains("s3cr3t"),
            "stored tail leaked secret head: {stored:?}"
        );
        assert!(
            !stored.contains("value"),
            "stored tail leaked secret tail: {stored:?}"
        );
    }

    #[test]
    fn tail_bytes_respects_utf8_boundaries() {
        assert_eq!(factory_core::text::tail_bytes("hello", 5), "hello");
        assert_eq!(factory_core::text::tail_bytes("éabc", 4), "abc");
    }
}
