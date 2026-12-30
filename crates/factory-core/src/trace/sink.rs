//! Where a harness sends spans while a step runs.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;

use super::model::SpanRecord;

/// Never blocks: a record a slow consumer cannot take is dropped and counted,
/// so tracing cannot stall or fail a step. Cost is charged separately.
#[derive(Debug, Clone)]
pub struct TraceSink {
    tx: Option<mpsc::Sender<SpanRecord>>,
    dropped: Arc<AtomicU64>,
}

impl TraceSink {
    /// A sink nobody listens to.
    #[must_use]
    pub fn discard() -> Self {
        Self {
            tx: None,
            dropped: Arc::default(),
        }
    }

    /// A sink holding at most `capacity` undelivered records.
    #[must_use]
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<SpanRecord>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let sink = Self {
            tx: Some(tx),
            dropped: Arc::default(),
        };
        (sink, rx)
    }

    pub fn emit(&self, record: SpanRecord) {
        let Some(tx) = &self.tx else {
            return;
        };
        if tx.try_send(record.bounded()).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records dropped so far.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;

    use super::*;
    use crate::trace::{GitCall, GitOperation, SpanDetail, SpanStatus};

    fn record() -> SpanRecord {
        SpanRecord {
            id: Uuid::new_v4(),
            started_at: Utc::now(),
            duration_ms: 1,
            status: SpanStatus::Ok,
            error: Some("é".repeat(1_000)),
            detail: SpanDetail::Git(GitCall {
                operation: GitOperation::Push,
            }),
        }
    }

    #[test]
    fn a_full_sink_drops_counts_and_never_blocks() {
        let (sink, mut rx) = TraceSink::channel(1);
        sink.emit(record());
        sink.clone().emit(record());
        assert_eq!(sink.dropped(), 1);
        let kept = rx.try_recv().expect("first record");
        assert_eq!(kept.error.map(|e| e.len()), Some(512));
    }
}
