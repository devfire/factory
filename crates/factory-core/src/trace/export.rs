//! The export outbox as the worker sees it, and the ports of an exporter.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::assemble::TraceSource;
use super::batch::ExportBatch;
use super::credential::StoredAuth;
use super::destination::TraceSigningKey;
use super::model::StoredSpan;
use crate::error::RunStoreError;
use crate::ids::{AttemptId, RunId, TraceDestinationId};

/// What one outbox row sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportUnit {
    /// An attempt and its leaf spans.
    Attempt(AttemptId),
    /// The run, state-visit and approval spans.
    Run,
}

/// The destination facts one send needs. A supplied credential is still sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportTarget {
    pub id: TraceDestinationId,
    pub tenant_id: Uuid,
    pub endpoint: String,
    pub auth: StoredAuth,
    pub capture_content: bool,
}

/// One outbox row, leased to this worker.
#[derive(Debug, Clone)]
pub struct ClaimedExport {
    pub target: ExportTarget,
    pub run_id: RunId,
    pub unit: ExportUnit,
    /// Raised whenever new data arrives for the row.
    pub generation: i64,
    pub claim_token: Uuid,
    /// Including this one.
    pub attempts: u32,
    /// A send was started before, so the receiver may hold these spans.
    pub sent_before: bool,
}

/// The rows a batch is built from.
#[derive(Debug, Clone)]
pub struct ExportSource {
    pub source: TraceSource,
    /// Leaf spans of an attempt unit.
    pub spans: Vec<StoredSpan>,
    /// The attempt's stored transcript, read only when content is captured.
    pub transcript: Option<Vec<u8>>,
}

#[async_trait]
pub trait TraceExportStore: Send + Sync + 'static {
    /// How long until a row of a destination outside `busy` can be claimed.
    async fn next_export_due(
        &self,
        busy: &[TraceDestinationId],
    ) -> Result<Option<Duration>, RunStoreError>;

    /// Leases at most one due row of each enabled destination outside `busy`.
    async fn claim_exports(
        &self,
        lease_ttl: Duration,
        busy: &[TraceDestinationId],
        limit: u32,
    ) -> Result<Vec<ClaimedExport>, RunStoreError>;

    /// `None` when the run or attempt no longer exists.
    async fn load_export(
        &self,
        claim: &ClaimedExport,
    ) -> Result<Option<ExportSource>, RunStoreError>;

    /// Records that a send is about to start: a lost reply may still have
    /// been received.
    async fn mark_export_sending(&self, claim: &ClaimedExport) -> Result<(), RunStoreError>;

    /// Settles the row. It stays queued if data arrived during the send.
    /// `error` records a partial success (the receiver rejected some spans)
    /// on the destination: the row settles but the tenant sees the refusal.
    async fn mark_export_delivered(
        &self,
        claim: &ClaimedExport,
        error: Option<&str>,
    ) -> Result<(), RunStoreError>;

    async fn retry_export(
        &self,
        claim: &ClaimedExport,
        delay: Duration,
        error: &str,
    ) -> Result<(), RunStoreError>;

    async fn dead_letter_export(
        &self,
        claim: &ClaimedExport,
        error: &str,
    ) -> Result<(), RunStoreError>;
}

/// Where an exporter publishes the public half of its signing key.
#[async_trait]
pub trait TraceSigningKeyStore: Send + Sync + 'static {
    async fn publish_signing_key(
        &self,
        key: &TraceSigningKey,
        expires_at: DateTime<Utc>,
    ) -> Result<(), RunStoreError>;
}

/// Why a send failed: a status code or category, never response text or an
/// address, since it is stored and shown to the tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("connection failed")]
    Connect,
    #[error("timed out")]
    Timeout,
    #[error("endpoint address is not allowed")]
    Blocked,
    #[error("receiver rejected spans")]
    Rejected,
    #[error("signing failed")]
    Signing,
    #[error("credential could not be read")]
    Credential,
    #[error("export failed")]
    Internal,
}

#[async_trait]
pub trait TraceExporter: Send + Sync + 'static {
    async fn export(&self, target: &ExportTarget, batch: &ExportBatch) -> Result<(), ExportError>;
}
