//! Relays a running step's output to the store, where followers read it.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::WorkerDeps;
use super::commit::claimed_fence;
use crate::error::RunStoreError;
use crate::ids::AttemptId;
use crate::model::{
    ClaimedTask, HarnessCommand, MAX_LIVE_OUTPUT_BYTES, OUTPUT_SKIPPED_MARKER, OutputChunk,
    OutputSink,
};
use crate::ports::{LeaseFence, RunWorkerStore};

/// Undelivered chunks (a harness read each) held before output is dropped.
const SINK_CAPACITY: usize = 256;
/// Output arriving within this long of a first chunk is written with it, which
/// bounds the write rate of a chatty step.
const COALESCE: Duration = Duration::from_millis(200);
/// Bounds one stored chunk.
const MAX_CHUNK_BYTES: usize = 16 * 1024;
/// Longest wait for the last output to be written after the step ended.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct LiveOutput {
    sink: OutputSink,
    writer: Option<JoinHandle<()>>,
}

impl LiveOutput {
    pub(super) fn start(
        deps: &WorkerDeps,
        claimed: &ClaimedTask,
        attempt_id: AttemptId,
        command: &HarnessCommand,
        exec_cancel: CancellationToken,
    ) -> Self {
        // The step's own output limit applies to what followers see too.
        let keep_bytes = match command {
            HarnessCommand::OmpYolo {
                max_output_bytes, ..
            }
            | HarnessCommand::Command {
                max_output_bytes, ..
            } => max_output_bytes.get().min(MAX_LIVE_OUTPUT_BYTES),
            HarnessCommand::GitPublish => {
                return Self {
                    sink: OutputSink::discard(),
                    writer: None,
                };
            }
        };
        let (sink, chunks) = OutputSink::channel(SINK_CAPACITY);
        let writer = tokio::spawn(write_output(
            Arc::clone(&deps.store),
            claimed_fence(claimed),
            attempt_id,
            keep_bytes,
            chunks,
            exec_cancel,
        ));
        Self {
            sink,
            writer: Some(writer),
        }
    }

    pub(super) fn sink(&self) -> OutputSink {
        self.sink.clone()
    }

    /// Waits for what the harness sent to be written.
    pub(super) async fn finish(self) {
        let Self { sink, writer } = self;
        drop(sink);
        let Some(mut writer) = writer else {
            return;
        };
        if tokio::time::timeout(FLUSH_TIMEOUT, &mut writer)
            .await
            .is_err()
        {
            warn!("live output was not flushed in time");
            writer.abort();
        }
    }
}

async fn write_output(
    store: Arc<dyn RunWorkerStore>,
    fence: LeaseFence,
    attempt_id: AttemptId,
    keep_bytes: usize,
    mut chunks: mpsc::Receiver<OutputChunk>,
    exec_cancel: CancellationToken,
) {
    while let Some(first) = chunks.recv().await {
        let mut batch = Vec::new();
        let mut dropped = push_bounded(&mut batch, first, keep_bytes);
        let coalesce = tokio::time::sleep(COALESCE);
        tokio::pin!(coalesce);
        loop {
            tokio::select! {
                () = &mut coalesce => break,
                next = chunks.recv() => match next {
                    Some(chunk) => dropped |= push_bounded(&mut batch, chunk, keep_bytes),
                    None => break,
                }
            }
        }
        let batch = split_bounded(batch, keep_bytes, dropped);
        match store
            .append_attempt_output(attempt_id, &fence, &batch, keep_bytes)
            .await
        {
            Ok(()) => {}
            // Another worker owns the task now (e.g. the run was
            // cancelled and its lease fenced): stop the harness too, so
            // it does not keep spending until the heartbeater notices.
            Err(RunStoreError::StaleLease { .. }) => {
                exec_cancel.cancel();
                return;
            }
            Err(err) => warn!(error = %err, "failed to store live output"),
        }
    }
}

/// Adds `chunk`, joining it to the previous one of the same stream, and drops
/// the oldest output once the batch could not be kept anyway. Returns whether
/// output was dropped.
#[must_use]
fn push_bounded(batch: &mut Vec<OutputChunk>, chunk: OutputChunk, keep_bytes: usize) -> bool {
    match batch.last_mut() {
        Some(last) if last.stream == chunk.stream => last.content.push_str(&chunk.content),
        _ => batch.push(chunk),
    }
    let mut total: usize = batch.iter().map(|c| c.content.len()).sum();
    let mut dropped = false;
    while total > keep_bytes.saturating_mul(2) && batch.len() > 1 {
        total -= batch.remove(0).content.len();
        dropped = true;
    }
    if let [only] = batch.as_mut_slice()
        && only.content.len() > keep_bytes.saturating_mul(2)
    {
        only.content = tail(&only.content, keep_bytes).to_owned();
        dropped = true;
    }
    dropped
}

/// Keeps the newest `keep_bytes` of the batch and cuts it into chunks of at
/// most [`MAX_CHUNK_BYTES`], marking where output was left out, here or
/// (`dropped`) while the batch was gathered.
fn split_bounded(batch: Vec<OutputChunk>, keep_bytes: usize, dropped: bool) -> Vec<OutputChunk> {
    let mut remaining = keep_bytes;
    let mut newest_first = Vec::new();
    let mut truncated = false;
    for chunk in batch.into_iter().rev() {
        let mut content = tail(&chunk.content, remaining);
        truncated |= content.len() < chunk.content.len();
        remaining -= content.len();
        while !content.is_empty() {
            let piece = tail(content, MAX_CHUNK_BYTES);
            // A limit smaller than one character keeps nothing of it.
            if piece.is_empty() {
                break;
            }
            content = content
                .get(..content.len() - piece.len())
                .unwrap_or_default();
            newest_first.push(OutputChunk {
                stream: chunk.stream,
                content: piece.to_owned(),
            });
        }
        if truncated {
            break;
        }
    }
    newest_first.reverse();
    if (truncated || dropped)
        && let Some(oldest) = newest_first.first_mut()
    {
        oldest.content.insert_str(0, OUTPUT_SKIPPED_MARKER);
    }
    newest_first
}

/// The longest suffix of `text` of at most `max_bytes` bytes.
fn tail(text: &str, max_bytes: usize) -> &str {
    let mut start = text.len().saturating_sub(max_bytes);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text.get(start..).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProcessStream;

    fn chunk(stream: ProcessStream, content: &str) -> OutputChunk {
        OutputChunk {
            stream,
            content: content.to_owned(),
        }
    }

    #[test]
    fn a_batch_keeps_the_newest_output_within_the_limit() {
        let mut batch = Vec::new();
        for content in ["aaaa", "bbbb"] {
            assert!(!push_bounded(
                &mut batch,
                chunk(ProcessStream::Stdout, content),
                6
            ));
        }
        let dropped = push_bounded(&mut batch, chunk(ProcessStream::Stderr, "éé"), 6);
        let kept = split_bounded(batch, 6, dropped);
        assert_eq!(
            kept,
            vec![
                chunk(ProcessStream::Stdout, &format!("{OUTPUT_SKIPPED_MARKER}bb")),
                chunk(ProcessStream::Stderr, "éé"),
            ]
        );
    }

    #[test]
    fn a_burst_cut_to_exactly_the_limit_is_still_marked() {
        for contents in [&["abcdefghijklm"][..], &["aaaaaaaaaaaa", "b"]] {
            let mut batch = Vec::new();
            let mut dropped = false;
            for (index, content) in contents.iter().enumerate() {
                let stream = if index == 0 {
                    ProcessStream::Stdout
                } else {
                    ProcessStream::Stderr
                };
                dropped |= push_bounded(&mut batch, chunk(stream, content), 6);
            }
            let kept = split_bounded(batch, 6, dropped);
            assert!(
                kept.first()
                    .is_some_and(|c| c.content.starts_with(OUTPUT_SKIPPED_MARKER)),
                "{kept:?}"
            );
        }
    }

    #[test]
    fn large_output_is_cut_into_bounded_chunks_in_order() {
        let text = "x".repeat(MAX_CHUNK_BYTES) + "y";
        let kept = split_bounded(vec![chunk(ProcessStream::Stdout, &text)], usize::MAX, false);
        assert_eq!(kept.len(), 2);
        assert_eq!(
            kept.iter().map(|c| c.content.as_str()).collect::<String>(),
            text
        );
    }
}
