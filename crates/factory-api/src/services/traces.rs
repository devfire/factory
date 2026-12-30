//! Run traces: the assembled structure, leaf spans and retention.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::ports::Clock;
use factory_core::trace::{
    MAX_SPANS_PAGE, MAX_TRACE_RETENTION_DAYS, StoredSpan, Trace, TraceSettings, TraceStore,
    assemble_trace,
};

use crate::error::ApiError;

/// One page of a run's leaf spans.
pub struct SpanPage {
    pub spans: Vec<StoredSpan>,
    /// Cursor for the next page.
    pub next_after_seq: i64,
    pub has_more: bool,
    /// When spans of this run were last removed by retention.
    pub pruned_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub struct TraceService {
    traces: Arc<dyn TraceStore>,
    clock: Arc<dyn Clock>,
}

impl TraceService {
    #[must_use]
    pub fn new(traces: Arc<dyn TraceStore>, clock: Arc<dyn Clock>) -> Self {
        Self { traces, clock }
    }

    /// Structure, totals and revisions of a run; no leaf spans.
    pub async fn get(&self, auth: &AuthContext, run_id: RunId) -> Result<Trace, ApiError> {
        Ok(assemble_trace(
            self.traces.load_trace_source(auth, run_id).await?,
        ))
    }

    /// Leaf spans with `seq > after_seq`.
    pub async fn spans(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<SpanPage, ApiError> {
        let limit = limit.clamp(1, MAX_SPANS_PAGE);
        // A negative cursor is refused after the run is known to exist.
        // limit + 1 (the port allows 501) keeps has_more exact when the page
        // holds exactly the last spans.
        let mut page = self
            .traces
            .list_trace_spans(auth, run_id, after_seq.max(0), limit.saturating_add(1))
            .await?;
        super::runs::validate_event_cursor(after_seq)?;
        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        let has_more = page.spans.len() > limit_usize;
        page.spans.truncate(limit_usize);
        let next_after_seq = page.spans.last().map_or(after_seq, |span| span.seq);
        Ok(SpanPage {
            spans: page.spans,
            next_after_seq,
            has_more,
            pruned_at: page.pruned_at,
        })
    }

    pub async fn settings(&self, auth: &AuthContext) -> Result<TraceSettings, ApiError> {
        Ok(self.traces.trace_settings(auth).await?)
    }

    pub async fn put_settings(
        &self,
        auth: &AuthContext,
        retention_days: u32,
    ) -> Result<TraceSettings, ApiError> {
        auth.require_admin("changing trace settings")?;
        if !(1..=MAX_TRACE_RETENTION_DAYS).contains(&retention_days) {
            return Err(ApiError::unprocessable(format!(
                "retention_days must be between 1 and {MAX_TRACE_RETENTION_DAYS}"
            )));
        }
        Ok(self
            .traces
            .put_trace_settings(auth, TraceSettings { retention_days }, self.clock.now())
            .await?)
    }
}
