//! Output of a running step, delivered before the step finishes. The complete
//! output is still stored with the run once it ends.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::ids::{AttemptId, TaskId};

/// Live output retained per attempt; older output is discarded.
pub const MAX_LIVE_OUTPUT_BYTES: usize = 256 * 1024;

/// Which stream of the step's process wrote a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessStream {
    Stdout,
    Stderr,
}

impl ProcessStream {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// A piece of redacted output as the harness captured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChunk {
    pub stream: ProcessStream,
    pub content: String,
}

/// A stored chunk of one attempt's live output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveOutputChunk {
    /// Increases per run. A jump means output was discarded in between.
    pub seq: i64,
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub state_name: String,
    pub stream: ProcessStream,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

/// Where a harness sends output while a step runs. Never blocks: output a
/// slow consumer cannot take is dropped and marked, so the step's process is
/// never stalled by its audience.
#[derive(Debug, Clone)]
pub struct OutputSink {
    tx: Option<mpsc::Sender<OutputChunk>>,
    dropped: Arc<AtomicBool>,
}

/// Stands in the stream where output was dropped.
pub const OUTPUT_SKIPPED_MARKER: &str = "\n[live output skipped]\n";

impl OutputSink {
    /// A sink nobody listens to.
    #[must_use]
    pub fn discard() -> Self {
        Self {
            tx: None,
            dropped: Arc::default(),
        }
    }

    /// A sink holding at most `capacity` undelivered chunks.
    #[must_use]
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<OutputChunk>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let sink = Self {
            tx: Some(tx),
            dropped: Arc::default(),
        };
        (sink, rx)
    }

    #[must_use]
    pub fn is_discarding(&self) -> bool {
        self.tx.is_none()
    }

    pub fn emit(&self, mut chunk: OutputChunk) {
        let Some(tx) = &self.tx else {
            return;
        };
        if self.dropped.swap(false, Ordering::Relaxed) {
            chunk.content.insert_str(0, OUTPUT_SKIPPED_MARKER);
        }
        if tx.try_send(chunk).is_err() {
            self.dropped.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(content: &str) -> OutputChunk {
        OutputChunk {
            stream: ProcessStream::Stdout,
            content: content.to_owned(),
        }
    }

    #[test]
    fn a_full_sink_drops_and_marks_the_gap() {
        let (sink, mut rx) = OutputSink::channel(1);
        sink.emit(chunk("a"));
        sink.emit(chunk("lost"));
        assert_eq!(rx.try_recv().unwrap().content, "a");
        sink.emit(chunk("c"));
        assert_eq!(
            rx.try_recv().unwrap().content,
            format!("{OUTPUT_SKIPPED_MARKER}c")
        );
    }
}
