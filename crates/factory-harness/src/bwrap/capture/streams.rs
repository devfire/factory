//! Bounded stdout/stderr tail readers, secret redaction holdback, and
//! final stream capture assembly for `bwrap` child processes.

use super::super::launch_err;
use super::super::live::LiveTap;
use super::super::nul::{strip_nul, strip_nul_json};
use super::super::omp_trace::{MAX_TRACE_LINE_BYTES, ToolTracer};
use super::StdoutMode;
use crate::omp::{
    MAX_OMP_LINE_PARSE_BYTES, OmpStreamParser, OmpStreamSummary, parse_omp_json_stdout,
};
use crate::path::{TailReadOutput, read_tail_async};
use crate::proxy::{redact_json_value, redact_secrets};
use factory_core::error::HarnessError;
use factory_core::model::{CostUsd, MAX_ARTIFACT_BYTES, OutputSink, ProcessStream};
use factory_core::trace::TraceSink;
use tokio::io::AsyncRead;
use tokio::time::Instant;

pub(in crate::bwrap) struct StreamCapture {
    pub(in crate::bwrap) tail: TailReadOutput,
    pub(in crate::bwrap) omp_summary: Option<OmpStreamSummary>,
}

pub(super) type TailReaderTask = tokio::task::JoinHandle<Result<StreamCapture, HarnessError>>;

/// How long the readers of a killed child get to reach end of stream.
const READER_DRAIN: std::time::Duration = std::time::Duration::from_millis(250);

pub(in crate::bwrap) fn warn_if_truncated(
    stream: &str,
    capture: &StreamCapture,
    max_output_bytes: usize,
) {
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
pub(in crate::bwrap) fn finish_captured_output(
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
    // NUL replacement also expands (1 -> 3 bytes), so it precedes truncation.
    let stdout = factory_core::text::tail_bytes(
        &strip_nul(redact_secrets(
            &String::from_utf8_lossy(&stdout_capture.tail.bytes),
            redaction_secrets,
        )),
        retained_cap,
    )
    .to_owned();
    let stderr = factory_core::text::tail_bytes(
        &strip_nul(redact_secrets(
            &String::from_utf8_lossy(&stderr_capture.tail.bytes),
            redaction_secrets,
        )),
        retained_cap,
    )
    .to_owned();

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
        strip_nul_json(value);
    }

    (
        status.code().unwrap_or(1),
        stdout,
        stderr,
        omp_cost,
        structured_output,
    )
}

/// Drains the child's stdout and stderr, relaying both to `output` as they
/// arrive.
pub(super) fn spawn_output_readers(
    child: &mut tokio::process::Child,
    max_bytes: usize,
    stdout_mode: StdoutMode,
    secrets: &[String],
    output: &OutputSink,
    trace: &TraceSink,
) -> (TailReaderTask, TailReaderTask) {
    let holdback = redaction_holdback(secrets);
    let tap = LiveTap::new(output, ProcessStream::Stdout, secrets);
    let tap = match stdout_mode {
        StdoutMode::OmpJsonStream => tap.decoding_omp(),
        StdoutMode::Raw => tap,
    };
    let tools = (stdout_mode == StdoutMode::OmpJsonStream)
        .then(|| ToolTracer::new(trace.clone(), secrets, MAX_TRACE_LINE_BYTES));
    let stdout = spawn_tail_reader(
        child.stdout.take(),
        max_bytes,
        holdback,
        stdout_mode,
        tap,
        tools,
    );
    let stderr = spawn_tail_reader(
        child.stderr.take(),
        max_bytes,
        holdback,
        StdoutMode::Raw,
        LiveTap::new(output, ProcessStream::Stderr, secrets),
        None,
    );
    (stdout, stderr)
}

/// Extra bytes the stored tail keeps past `max_bytes` so `finish_captured_output` can
/// still redact a secret the eviction boundary split. Matches the `>= 4` floor of
/// `redact_secrets`; callers re-truncate to `max_bytes` after redacting.
pub(super) fn redaction_holdback(secrets: &[String]) -> usize {
    secrets
        .iter()
        .filter(|s| s.len() >= 4)
        .map(String::len)
        .max()
        .map_or(0, |m| m - 1)
}

pub(in crate::bwrap) fn spawn_tail_reader<R: AsyncRead + Unpin + Send + 'static>(
    handle: Option<R>,
    max_bytes: usize,
    holdback: usize,
    mode: StdoutMode,
    mut live: LiveTap,
    mut tools: Option<ToolTracer>,
) -> TailReaderTask {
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
                let tail = read_tail_async(r, max_bytes, holdback, |chunk| live.push(chunk))
                    .await
                    .map_err(|e| {
                        launch_err(format!("failed reading harness stream: {e}"), false)
                    })?;
                live.finish();
                Ok(StreamCapture {
                    tail,
                    omp_summary: None,
                })
            }
            StdoutMode::OmpJsonStream => {
                let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES.max(max_bytes));
                let tail = read_tail_async(r, max_bytes, holdback, |chunk| {
                    parser.push(chunk);
                    live.push(chunk);
                    if let Some(tools) = tools.as_mut() {
                        tools.push(chunk);
                    }
                })
                .await
                .map_err(|e| launch_err(format!("failed reading harness stream: {e}"), false))?;
                live.finish();
                Ok(StreamCapture {
                    tail,
                    omp_summary: Some(parser.finish()),
                })
            }
        }
    })
}

/// Lets the readers of a killed child finish, so the last events are seen,
/// then aborts them. Returns once both are gone: a dropped stdout reader
/// records its open tool calls.
pub(super) async fn stop_readers(mut stdout_task: TailReaderTask, mut stderr_task: TailReaderTask) {
    let drain = Instant::now() + READER_DRAIN;
    for task in [&mut stdout_task, &mut stderr_task] {
        if tokio::time::timeout_at(drain, &mut *task).await.is_err() {
            task.abort();
            drop(task.await);
        }
    }
}

pub(super) async fn join_tail_readers(
    stdout_task: TailReaderTask,
    stderr_task: TailReaderTask,
) -> Result<(StreamCapture, StreamCapture), HarnessError> {
    Ok((
        join_tail_reader(stdout_task, "stdout").await?,
        join_tail_reader(stderr_task, "stderr").await?,
    ))
}

async fn join_tail_reader(
    task: TailReaderTask,
    stream_name: &str,
) -> Result<StreamCapture, HarnessError> {
    task.await
        .map_err(|e| launch_err(format!("{stream_name} task failed: {e}"), false))?
}
