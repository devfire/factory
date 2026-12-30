//! Tenant-scoped reads of traces and their retention setting. Workers write
//! spans through [`crate::ports::RunWorkerStore::append_trace_spans`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use super::assemble::TraceSource;
use super::model::StoredSpan;
use crate::error::RunStoreError;
use crate::identity::AuthContext;
use crate::ids::RunId;

pub const DEFAULT_TRACE_RETENTION_DAYS: u32 = 90;
pub const MAX_TRACE_RETENTION_DAYS: u32 = 3_650;
/// Most spans one page returns.
pub const MAX_SPANS_PAGE: u32 = 500;
/// Most spans one store query returns: one more than a page, so the caller
/// can tell an exactly-full last page from a page with more behind it.
pub const MAX_SPANS_PAGE_QUERY: u32 = 501;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceSettings {
    /// Spans older than this are pruned. Usage totals are not.
    pub retention_days: u32,
}

impl Default for TraceSettings {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_TRACE_RETENTION_DAYS,
        }
    }
}

/// Spans of a run after a cursor, in `seq` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSpanPage {
    pub spans: Vec<StoredSpan>,
    /// When spans of this run were last pruned.
    pub pruned_at: Option<DateTime<Utc>>,
}

#[async_trait]
pub trait TraceStore: Send + Sync + 'static {
    /// Everything [`super::assemble_trace`] needs, or
    /// [`RunStoreError::RunNotFound`] outside `auth.tenant_id`.
    async fn load_trace_source(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<TraceSource, RunStoreError>;

    async fn list_trace_spans(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<TraceSpanPage, RunStoreError>;

    async fn trace_settings(&self, auth: &AuthContext) -> Result<TraceSettings, RunStoreError>;

    /// Fails closed for member roles.
    async fn put_trace_settings(
        &self,
        auth: &AuthContext,
        settings: TraceSettings,
        now: DateTime<Utc>,
    ) -> Result<TraceSettings, RunStoreError>;
}
