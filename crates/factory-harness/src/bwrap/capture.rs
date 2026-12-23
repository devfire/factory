use super::outcome::provider_debits;
use super::session::{ProxySession, proxy_known_cost, revoke_and_snapshot};
use super::{SANDBOX_QUOTA_CHECK_INTERVAL, SANDBOX_WRITABLE_QUOTA_BYTES, launch_err};
use crate::omp::{
    MAX_OMP_LINE_PARSE_BYTES, OmpStreamParser, OmpStreamSummary, parse_omp_json_stdout,
};
use crate::path::{TailReadOutput, read_tail_async};
use crate::proxy::{redact_json_value, redact_secrets};
use factory_core::error::{HarnessError, HarnessErrorKind};
use factory_core::model::{CostUsd, HarnessCommand, MAX_ARTIFACT_BYTES};
use std::path::Path;
use tokio::io::AsyncRead;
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
    pub(super) proxy_cost: Option<CostUsd>,
}

pub(super) struct StreamCapture {
    pub(super) tail: TailReadOutput,
    pub(super) omp_summary: Option<OmpStreamSummary>,
}

/// Total size of regular files beneath `root`, stopping early once `cap` is
/// exceeded. Symlinks are never followed (their own size counts, not the
/// target's), so a sandbox-planted symlink cannot inflate or escape the
/// measurement. Unreadable entries count as `cap + 1` (fail closed: an
/// unmeasurable tree is treated as over quota).
pub(super) fn dir_size_capped(root: &Path, cap: u64) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return cap.saturating_add(1);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                return cap.saturating_add(1);
            };
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                total = total.saturating_add(metadata.len());
                if total > cap {
                    return total;
                }
            }
        }
    }
    total
}

/// Host directories whose growth the writable-disk quota watchdog bounds
/// (`/workspace` above its checkout baseline, `/out` from empty).
pub(super) struct DiskQuotaDirs<'a> {
    pub(super) workspace_dir: &'a Path,
    pub(super) out_dir: &'a Path,
}

/// Revokes the session grant and attaches the proxy-observed spend
/// (aggregate and per-connection) to `error`, for every failure path
/// of `run_bwrap_and_capture` (issue #83).
pub(super) async fn revoked_spend_error(
    session: &mut ProxySession,
    error: HarnessError,
) -> HarnessError {
    let snapshot = revoke_and_snapshot(session.token_guard.take()).await;
    error.with_observed_spend(
        proxy_known_cost(snapshot.as_ref()),
        provider_debits(snapshot.as_ref(), &session.scoped_connections),
    )
}

/// Total size of the workspace tree before the run (full walk, no
/// cap: the checkout itself may exceed the quota). Measured on the
/// blocking pool: the walk is filesystem I/O.
pub(super) async fn workspace_size(workspace_dir: &Path) -> u64 {
    let workspace_dir = workspace_dir.to_path_buf();
    tokio::task::spawn_blocking(move || dir_size_capped(&workspace_dir, u64::MAX))
        .await
        .unwrap_or(0)
}

/// Whether `/workspace` grew past the writable quota above its
/// baseline, or `/out` exceeds the quota outright. Measured on the
/// blocking pool; the walk early-exits once the quota is exceeded.
pub(super) async fn over_disk_quota(
    workspace_dir: &Path,
    out_dir: &Path,
    workspace_baseline: u64,
) -> bool {
    let workspace_dir = workspace_dir.to_path_buf();
    let out_dir = out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        dir_size_capped(
            &workspace_dir,
            workspace_baseline.saturating_add(SANDBOX_WRITABLE_QUOTA_BYTES),
        ) > workspace_baseline.saturating_add(SANDBOX_WRITABLE_QUOTA_BYTES)
            || dir_size_capped(&out_dir, SANDBOX_WRITABLE_QUOTA_BYTES)
                > SANDBOX_WRITABLE_QUOTA_BYTES
    })
    .await
    .unwrap_or(false)
}

pub(super) fn warn_if_truncated(stream: &str, capture: &StreamCapture, max_output_bytes: usize) {
    if capture.tail.truncated {
        tracing::warn!(
            stream = %stream,
            total_bytes = capture.tail.total_bytes,
            retained_bytes = capture.tail.bytes.len(),
            max_output_bytes,
            "harness output exceeded limit; retained bounded tail"
        );
    }
}

/// Builds the `CapturedOutput` fields from the joined stream
/// captures: truncation warnings, secret redaction with tail
/// truncation on a UTF-8 char boundary, and `omp` JSON-stream
/// cost/structured-output extraction (with the pretty-printed
/// single-JSON fallback).
pub(super) fn finish_captured_output(
    status: std::process::ExitStatus,
    stdout_capture: StreamCapture,
    stderr_capture: &StreamCapture,
    max_output_bytes: factory_core::model::OutputByteLimit,
    stdout_mode: StdoutMode,
    redaction_secrets: &[String],
) -> (
    i32,
    String,
    String,
    Option<CostUsd>,
    Option<serde_json::Value>,
) {
    warn_if_truncated("stdout", &stdout_capture, max_output_bytes.get());
    warn_if_truncated("stderr", stderr_capture, max_output_bytes.get());

    let retained_cap = max_output_bytes.get().min(MAX_ARTIFACT_BYTES);
    // UTF-8 lossy replacement (1 -> 3 bytes) or redacting a short secret to
    // `[REDACTED]` can expand a stream that sat near the cap; tail-truncate
    // on a UTF-8 char boundary so artifact persistence always succeeds.
    let stdout = tail_truncate_str(
        redact_secrets(
            &String::from_utf8_lossy(&stdout_capture.tail.bytes),
            redaction_secrets,
        ),
        retained_cap,
    );
    let stderr = tail_truncate_str(
        redact_secrets(
            &String::from_utf8_lossy(&stderr_capture.tail.bytes),
            redaction_secrets,
        ),
        retained_cap,
    );

    let (omp_cost, mut structured_output) = match stdout_mode {
        StdoutMode::OmpJsonStream => {
            let summary = stdout_capture.omp_summary.unwrap_or_default();
            if !stdout_capture.tail.truncated
                && summary.cost_usd.is_none()
                && summary.structured_output.is_none()
            {
                // Fallback for pretty-printed multi-line single JSON output.
                parse_omp_json_stdout(&stdout)
            } else {
                (summary.cost_usd, summary.structured_output)
            }
        }
        StdoutMode::Raw => (None, None),
    };
    if let Some(value) = &mut structured_output {
        redact_json_value(value, redaction_secrets);
    }

    (
        status.code().unwrap_or(1),
        stdout,
        stderr,
        omp_cost,
        structured_output,
    )
}

pub(super) async fn run_bwrap_and_capture(
    cmd: &mut Command,
    max_output_bytes: factory_core::model::OutputByteLimit,
    stdout_mode: StdoutMode,
    session: &mut ProxySession,
    deadline: Instant,
    cancel: CancellationToken,
    quota_dirs: DiskQuotaDirs<'_>,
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
    let workspace_baseline = workspace_size(workspace_dir).await;
    let mut child = cmd
        .spawn()
        .map_err(|e| launch_err(format!("failed to spawn bwrap: {e}"), true))?;
    let stdout_task = spawn_tail_reader(child.stdout.take(), max_output_bytes.get(), stdout_mode);
    let stderr_task =
        spawn_tail_reader(child.stderr.take(), max_output_bytes.get(), StdoutMode::Raw);

    // Proxy-observed spend is carried on every failure path too, so a
    // timed-out/cancelled attempt still debits the run. The snapshot is
    // taken *after* revoking the grant (see `revoke_and_snapshot`).
    let mut quota_tick = tokio::time::interval(SANDBOX_QUOTA_CHECK_INTERVAL);
    quota_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let status = loop {
        tokio::select! {
            () = cancel.cancelled() => {
                kill_and_reap(&mut child).await;
                stdout_task.abort();
                stderr_task.abort();
                return Err(
                    revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Cancelled)).await,
                );
            }
            () = tokio::time::sleep_until(deadline) => {
                kill_and_reap(&mut child).await;
                stdout_task.abort();
                stderr_task.abort();
                return Err(
                    revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Timeout)).await,
                );
            }
            _ = quota_tick.tick() => {
                // Quota check on the blocking pool; awaiting it delays
                // cancel/deadline handling by at most one walk, which
                // early-exits as soon as the quota is exceeded.
                if over_disk_quota(workspace_dir, out_dir, workspace_baseline).await {
                    kill_and_reap(&mut child).await;
                    stdout_task.abort();
                    stderr_task.abort();
                    let quota_error = HarnessError::new(HarnessErrorKind::WorkspaceFailed {
                        message: format!(
                            "sandbox exceeded writable disk quota of {SANDBOX_WRITABLE_QUOTA_BYTES} bytes on /workspace or /out"
                        ),
                        retryable: false,
                    });
                    return Err(revoked_spend_error(session, quota_error).await);
                }
            }
            wait_res = child.wait() => break wait_res,
        }
    };
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            stdout_task.abort();
            stderr_task.abort();
            let wait_error = launch_err(format!("failed waiting for bwrap child: {e}"), true);
            return Err(revoked_spend_error(session, wait_error).await);
        }
    };
    let usage_snapshot = revoke_and_snapshot(session.token_guard.take()).await;
    let proxy_cost = proxy_known_cost(usage_snapshot.as_ref());
    let llm_debits = provider_debits(usage_snapshot.as_ref(), &session.scoped_connections);

    let stdout_capture =
        join_tail_reader(stdout_task, "stdout", proxy_cost, llm_debits.clone()).await?;
    let stderr_capture = join_tail_reader(stderr_task, "stderr", proxy_cost, llm_debits).await?;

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
        proxy_cost,
    })
}

pub(super) fn spawn_tail_reader<R: AsyncRead + Unpin + Send + 'static>(
    handle: Option<R>,
    max_bytes: usize,
    mode: StdoutMode,
) -> tokio::task::JoinHandle<Result<StreamCapture, HarnessError>> {
    tokio::spawn(async move {
        let Some(r) = handle else {
            return Ok(StreamCapture {
                tail: TailReadOutput {
                    bytes: Vec::new(),
                    total_bytes: 0,
                    truncated: false,
                },
                omp_summary: match mode {
                    StdoutMode::OmpJsonStream => Some(OmpStreamSummary::default()),
                    StdoutMode::Raw => None,
                },
            });
        };
        match mode {
            StdoutMode::Raw => {
                let tail = read_tail_async(r, max_bytes, |_| {}).await.map_err(|e| {
                    launch_err(format!("failed reading harness stream: {e}"), false)
                })?;
                Ok(StreamCapture {
                    tail,
                    omp_summary: None,
                })
            }
            StdoutMode::OmpJsonStream => {
                let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES.max(max_bytes));
                let tail = read_tail_async(r, max_bytes, |chunk| parser.push(chunk))
                    .await
                    .map_err(|e| {
                        launch_err(format!("failed reading harness stream: {e}"), false)
                    })?;
                Ok(StreamCapture {
                    tail,
                    omp_summary: Some(parser.finish()),
                })
            }
        }
    })
}

pub(super) async fn join_tail_reader(
    task: tokio::task::JoinHandle<Result<StreamCapture, HarnessError>>,
    stream_name: &str,
    proxy_cost: Option<CostUsd>,
    llm_debits: Vec<(uuid::Uuid, CostUsd)>,
) -> Result<StreamCapture, HarnessError> {
    task.await
        .map_err(|e| {
            launch_err(format!("{stream_name} task failed: {e}"), false)
                .with_observed_spend(proxy_cost, llm_debits.clone())
        })?
        .map_err(|e| e.with_llm_debits(llm_debits))
}

pub(super) fn tail_truncate_str(s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while !s.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    s.get(start..).unwrap_or_default().to_owned()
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
    #[tokio::test]
    async fn spawn_tail_reader_retains_bounded_tail_and_extracts_omp_summary() {
        let ok = super::spawn_tail_reader(
            Some(std::io::Cursor::new(b"hello".to_vec())),
            5,
            super::StdoutMode::Raw,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ok.tail.bytes, b"hello");
        assert!(!ok.tail.truncated);

        let truncated = super::spawn_tail_reader(
            Some(std::io::Cursor::new(b"hello!".to_vec())),
            5,
            super::StdoutMode::Raw,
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
        let stream =
            format!("{{\"type\":\"turn_end\",\"usage\":{{\"cost_usd\":0.33}}}}\n{envelope}\n");
        let captured = super::spawn_tail_reader(
            Some(std::io::Cursor::new(stream.as_bytes().to_vec())),
            128,
            super::StdoutMode::OmpJsonStream,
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

    #[test]
    fn tail_truncate_str_respects_utf8_boundaries() {
        assert_eq!(super::tail_truncate_str("hello".to_owned(), 5), "hello");
        assert_eq!(super::tail_truncate_str("éabc".to_owned(), 4), "abc");
    }
}
