//! Sends due outbox rows. Each destination is sent to on its own, so one that
//! hangs delays nobody else, and nothing here can block or fail a run.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use super::batch::build_export_batch;
use super::export::{ClaimedExport, ExportError, TraceExportStore, TraceExporter};
use crate::events::{ChangeEvent, EventBus, next_wake, sleep_if_due};
use crate::ids::TraceDestinationId;
use crate::model::RetryPolicy;

/// Most sends in flight, each to a different destination.
const MAX_IN_FLIGHT: usize = 16;
/// Longer than the slowest send of one row, so a row is not sent twice at once.
const LEASE_TTL: Duration = Duration::from_mins(5);
/// Least time between claims while a due row stays out of reach.
const MIN_CLAIM_GAP: Duration = Duration::from_millis(100);
/// Pause after the store failed.
const STORE_RETRY: Duration = Duration::from_secs(5);
/// Longest the rows already due are still sent after shutdown began.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Backoff of a failing row; a row past `max_attempts` is a dead letter.
const RETRY: RetryPolicy = RetryPolicy {
    max_attempts: 8,
    initial_interval: Duration::from_secs(5),
    max_interval: Duration::from_mins(15),
    backoff_multiplier: 4.0,
};

fn wakes(event: &ChangeEvent) -> bool {
    matches!(event, ChangeEvent::TraceExport | ChangeEvent::Resync)
}

#[derive(Clone)]
pub struct TraceExportLoop {
    store: Arc<dyn TraceExportStore>,
    exporter: Arc<dyn TraceExporter>,
    events: Arc<dyn EventBus>,
    retry: RetryPolicy,
}

impl TraceExportLoop {
    #[must_use]
    pub fn new(
        store: Arc<dyn TraceExportStore>,
        exporter: Arc<dyn TraceExporter>,
        events: Arc<dyn EventBus>,
    ) -> Self {
        Self {
            store,
            exporter,
            events,
            retry: RETRY,
        }
    }

    /// Replaces the backoff, so tests need not wait for it.
    #[must_use]
    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Sends until `cancel` fires, then what is already due, for a bounded
    /// time. Rows left over are sent by the next start.
    pub async fn run_until_cancelled(&self, cancel: CancellationToken) {
        let mut changes = self.events.subscribe();
        let mut sends: JoinSet<()> = JoinSet::new();
        let mut busy: HashMap<Id, TraceDestinationId> = HashMap::new();
        let mut drain_until: Option<Instant> = None;
        loop {
            let held: Vec<TraceDestinationId> = busy.values().copied().collect();
            let wait = match self.claim(&held, &mut sends, &mut busy).await {
                Ok(wait) => wait,
                Err(err) => {
                    warn!(error = %err, "failed to claim trace exports");
                    Some(STORE_RETRY)
                }
            };
            if drain_until.is_some() && busy.is_empty() && wait != Some(MIN_CLAIM_GAP) {
                return;
            }
            tokio::select! {
                () = cancel.cancelled(), if drain_until.is_none() => {
                    drain_until = Some(Instant::now() + DRAIN_TIMEOUT);
                }
                () = sleep_if_due(drain_until.map(|until| until.duration_since(Instant::now()))) => {
                    warn!("trace export drain deadline expired");
                    return;
                }
                Some(joined) = sends.join_next_with_id() => {
                    let id = match joined {
                        Ok((id, ())) => id,
                        Err(err) => {
                            error!(error = %err, "trace export task failed");
                            err.id()
                        }
                    };
                    busy.remove(&id);
                }
                () = next_wake(Some(&mut changes), wakes) => {}
                () = sleep_if_due(wait) => {}
            }
        }
    }

    /// Starts what is due and returns how long until more is.
    async fn claim(
        &self,
        held: &[TraceDestinationId],
        sends: &mut JoinSet<()>,
        busy: &mut HashMap<Id, TraceDestinationId>,
    ) -> Result<Option<Duration>, crate::error::RunStoreError> {
        let free = MAX_IN_FLIGHT.saturating_sub(held.len());
        if free == 0 {
            return Ok(None);
        }
        let limit = u32::try_from(free).unwrap_or(u32::MAX);
        let claims = self.store.claim_exports(LEASE_TTL, held, limit).await?;
        for claim in claims {
            let destination = claim.target.id;
            let this = self.clone();
            let task = sends.spawn(async move { this.deliver(claim).await });
            busy.insert(task.id(), destination);
        }
        let held: Vec<TraceDestinationId> = busy.values().copied().collect();
        let due = self.store.next_export_due(&held).await?;
        Ok(due.map(|due| due.max(MIN_CLAIM_GAP)))
    }

    async fn send(&self, claim: &ClaimedExport) -> Result<(), ExportError> {
        let loaded = self.store.load_export(claim).await.map_err(|err| {
            warn!(error = %err, "failed to load a trace export");
            ExportError::Internal
        })?;
        let Some(source) = loaded else {
            return Ok(());
        };
        let batch = build_export_batch(
            claim.target.tenant_id,
            claim.unit,
            source,
            claim.target.capture_content,
            claim.sent_before,
        );
        if batch.spans.is_empty() {
            return Ok(());
        }
        self.store.mark_export_sending(claim).await.map_err(|err| {
            warn!(error = %err, "failed to record a trace send");
            ExportError::Internal
        })?;
        self.exporter.export(&claim.target, &batch).await
    }

    async fn deliver(&self, claim: ClaimedExport) {
        let (outcome, settled) = match self.send(&claim).await {
            Ok(()) => (
                "delivered",
                self.store.mark_export_delivered(&claim, None).await,
            ),
            // A partial success must not be retried (the OTLP spec forbids
            // it): settle the row and record the refusal on the destination.
            Err(ExportError::Rejected) => {
                let error = ExportError::Rejected.to_string();
                (
                    "partial_success",
                    self.store.mark_export_delivered(&claim, Some(&error)).await,
                )
            }
            Err(err) if claim.attempts >= self.retry.max_attempts => (
                "dead_letter",
                self.store
                    .dead_letter_export(&claim, &err.to_string())
                    .await,
            ),
            Err(err) => (
                "retried",
                self.store
                    .retry_export(
                        &claim,
                        self.retry.next_delay(claim.attempts),
                        &err.to_string(),
                    )
                    .await,
            ),
        };
        metrics::counter!("factory_worker_trace_exports_total", "outcome" => outcome).increment(1);
        // The lease lapses and the row is sent again.
        if let Err(err) = settled {
            warn!(error = %err, outcome, "failed to settle a trace export");
        }
    }
}
