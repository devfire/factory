//! Spans of the host-side git and change-request operations.

use std::time::Instant;

use chrono::{DateTime, Utc};
use factory_core::trace::{GitCall, GitOperation, SpanDetail, SpanRecord, SpanStatus, TraceSink};
use uuid::Uuid;

/// One operation. Dropped before [`GitSpan::finish`] (the step was
/// cancelled or timed out mid-way) it is recorded as aborted.
pub(super) struct GitSpan {
    sink: TraceSink,
    started_at: DateTime<Utc>,
    started: Instant,
    operation: Option<GitOperation>,
}

impl GitSpan {
    pub(super) fn start(sink: &TraceSink, operation: GitOperation) -> Self {
        Self {
            sink: sink.clone(),
            started_at: Utc::now(),
            started: Instant::now(),
            operation: Some(operation),
        }
    }

    /// Records the outcome and passes `result` through. Error text is not
    /// kept: it can carry remote URLs.
    pub(super) fn finish<T, E>(mut self, result: Result<T, E>) -> Result<T, E> {
        if result.is_ok() {
            self.emit(SpanStatus::Ok, None);
        } else {
            self.emit(SpanStatus::Error, Some("failed"));
        }
        result
    }

    fn emit(&mut self, status: SpanStatus, error: Option<&str>) {
        let Some(operation) = self.operation.take() else {
            return;
        };
        self.sink.emit(SpanRecord {
            id: Uuid::new_v4(),
            started_at: self.started_at,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status,
            error: error.map(str::to_owned),
            detail: SpanDetail::Git(GitCall { operation }),
        });
    }
}

impl Drop for GitSpan {
    fn drop(&mut self) {
        self.emit(SpanStatus::Aborted, Some("interrupted"));
    }
}
