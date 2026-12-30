//! Domain change-notification bus used to drive real-time SSE streams without
//! per-connection database polling.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use uuid::Uuid;

use crate::ids::{RunId, WorkItemId, WorkflowId};

/// Default bounded capacity of the in-process broadcast fan-out channel.
///
/// Slow subscribers that fall behind by more than this many notifications
/// receive [`ChangeEvent::Resync`] so they catch up from durable storage.
pub const DEFAULT_EVENT_BUS_CAPACITY: usize = 1024;

/// Lightweight domain change notification emitted on transaction commit.
///
/// Durable state always lives in the store (`run_events`, `workflow_runs`,
/// `workflows`). These notifications are wake-up signals telling live
/// subscribers which tenant/entity changed so they can read only when needed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChangeEvent {
    /// A run or one of its tasks/approvals/events changed.
    Run {
        tenant_id: Uuid,
        run_id: RunId,
        seq: i64,
    },
    /// A saved workflow was created, revised, updated, or archived.
    Workflow {
        tenant_id: Uuid,
        workflow_id: WorkflowId,
    },
    /// A work item in the backlog changed state or priority.
    WorkItem {
        tenant_id: Uuid,
        work_item_id: WorkItemId,
    },
    /// A tenant resource listed on its own page changed.
    Resource {
        tenant_id: Uuid,
        resource: ResourceKind,
    },
    /// A task became claimable. Wakes idle workers; carries no identity
    /// because claiming is tenant-agnostic.
    TaskReady,
    /// A run of a repository finished, so its `max_concurrent_runs` has room.
    CapacityFreed,
    /// A running step of this run wrote output.
    TaskOutput { tenant_id: Uuid, run_id: RunId },
    /// A step of this run stored trace spans.
    TraceSpans { tenant_id: Uuid, run_id: RunId },
    /// A trace export was queued or became due. Wakes exporters; carries no
    /// identity because claiming is tenant-agnostic.
    TraceExport,
    /// The underlying listener reconnected or this subscriber lagged;
    /// consumers should resync their view from the store.
    Resync,
}

/// The kind of resource named by [`ChangeEvent::Resource`].
///
/// The serialized names are written by the triggers in migration 0034.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Schedule,
    Repository,
    ForgeConnection,
    LlmProvider,
    McpServer,
    Skill,
    TraceDestination,
}

/// Non-blocking receive outcome for [`ChangeSubscription::try_recv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TryRecvEvent {
    Event(ChangeEvent),
    Empty,
    Closed,
}

/// Subscription handle to an [`EventBus`].
#[derive(Debug)]
pub struct ChangeSubscription {
    rx: broadcast::Receiver<ChangeEvent>,
}

impl ChangeSubscription {
    /// Waits for the next [`ChangeEvent`], or returns `None` when the bus
    /// has been shut down.
    ///
    /// Cancellation-safe: dropping the returned future inside `tokio::select!`
    /// never loses a notification.
    pub async fn recv(&mut self) -> Option<ChangeEvent> {
        match self.rx.recv().await {
            Ok(event) => Some(event),
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                metrics::counter!("factory_event_bus_subscriber_lag_total").increment(1);
                warn!(skipped, "event bus subscriber lagged; emitting resync");
                Some(ChangeEvent::Resync)
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }

    /// Attempts to receive an already-buffered [`ChangeEvent`] without waiting.
    pub fn try_recv(&mut self) -> TryRecvEvent {
        match self.rx.try_recv() {
            Ok(event) => TryRecvEvent::Event(event),
            Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                metrics::counter!("factory_event_bus_subscriber_lag_total").increment(1);
                warn!(skipped, "event bus subscriber lagged; emitting resync");
                TryRecvEvent::Event(ChangeEvent::Resync)
            }
            Err(broadcast::error::TryRecvError::Empty) => TryRecvEvent::Empty,
            Err(broadcast::error::TryRecvError::Closed) => TryRecvEvent::Closed,
        }
    }
}

/// Resolves on the next change `wakes` accepts and drops the rest of the
/// backlog: one pass over durable state answers any number of them. Never
/// resolves without a subscription or once its bus is gone, leaving the
/// caller's timer, if it has one.
///
/// Cancellation-safe, as [`ChangeSubscription::recv`] is.
pub async fn next_wake(
    changes: Option<&mut ChangeSubscription>,
    wakes: impl Fn(&ChangeEvent) -> bool,
) {
    let Some(changes) = changes else {
        return std::future::pending().await;
    };
    loop {
        match changes.recv().await {
            Some(event) if wakes(&event) => break,
            Some(_) => {}
            None => return std::future::pending().await,
        }
    }
    while matches!(changes.try_recv(), TryRecvEvent::Event(_)) {}
}

/// Sleeps for `delay`; never resolves without one, leaving the caller to be
/// woken by a change.
pub async fn sleep_if_due(delay: Option<Duration>) {
    match delay {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending().await,
    }
}

/// Port for subscribing to real-time domain change notifications.
pub trait EventBus: Send + Sync + 'static {
    fn subscribe(&self) -> ChangeSubscription;

    /// Token cancelled when the bus's underlying listener task ends, for
    /// any reason (including a panic). Process supervisors select on this
    /// and shut down non-zero when it fires before their own cancellation:
    /// a dead listener otherwise keeps the broadcast sender open, so
    /// subscribers never observe the bus closing. Buses with no such task
    /// (the in-process test bus) return a token that never cancels.
    fn listener_done(&self) -> CancellationToken {
        CancellationToken::new()
    }
}

/// In-process fan-out [`EventBus`] backed by a bounded `tokio::sync::broadcast`
/// channel.
///
/// Used both as the local fan-out layer inside `PgEventBus` (bridged from a
/// single Postgres `LISTEN` connection) and directly in unit/integration tests.
#[derive(Debug, Clone)]
pub struct BroadcastEventBus {
    tx: broadcast::Sender<ChangeEvent>,
}

impl BroadcastEventBus {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self { tx }
    }

    /// Publishes `event` to all active subscribers.
    ///
    /// No-op when zero subscribers are currently connected.
    pub fn publish(&self, event: ChangeEvent) {
        // `SendError` only occurs when there are zero active receivers,
        // which is normal whenever no SSE clients are connected.
        let _receivers = self.tx.send(event).unwrap_or(0);
    }
}

impl Default for BroadcastEventBus {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_BUS_CAPACITY)
    }
}

impl EventBus for BroadcastEventBus {
    fn subscribe(&self) -> ChangeSubscription {
        ChangeSubscription {
            rx: self.tx.subscribe(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trigger_payloads_decode() {
        let tenant_id = Uuid::from_u128(1);
        let decode = |json: String| serde_json::from_str::<ChangeEvent>(&json).unwrap();
        for (name, resource) in [
            ("schedule", ResourceKind::Schedule),
            ("repository", ResourceKind::Repository),
            ("forge_connection", ResourceKind::ForgeConnection),
            ("llm_provider", ResourceKind::LlmProvider),
            ("mcp_server", ResourceKind::McpServer),
            ("skill", ResourceKind::Skill),
            ("trace_destination", ResourceKind::TraceDestination),
        ] {
            let json =
                format!(r#"{{"kind":"resource","tenant_id":"{tenant_id}","resource":"{name}"}}"#);
            assert_eq!(
                decode(json),
                ChangeEvent::Resource {
                    tenant_id,
                    resource
                }
            );
        }
        assert_eq!(
            decode(r#"{"kind":"task_ready"}"#.to_owned()),
            ChangeEvent::TaskReady
        );
    }

    #[tokio::test]
    async fn broadcast_bus_delivers_and_signals_lag_as_resync() {
        let bus = BroadcastEventBus::new(2);
        let mut sub = bus.subscribe();
        let tenant_id = Uuid::new_v4();
        let run_id = RunId::new();

        bus.publish(ChangeEvent::Run {
            tenant_id,
            run_id,
            seq: 1,
        });
        assert_eq!(
            sub.recv().await,
            Some(ChangeEvent::Run {
                tenant_id,
                run_id,
                seq: 1,
            })
        );

        // Overflow capacity (2) so the subscriber lags.
        for seq in 2..=5 {
            bus.publish(ChangeEvent::Run {
                tenant_id,
                run_id,
                seq,
            });
        }
        assert_eq!(sub.recv().await, Some(ChangeEvent::Resync));
        assert_eq!(
            sub.try_recv(),
            TryRecvEvent::Event(ChangeEvent::Run {
                tenant_id,
                run_id,
                seq: 4,
            })
        );
        assert_eq!(
            sub.try_recv(),
            TryRecvEvent::Event(ChangeEvent::Run {
                tenant_id,
                run_id,
                seq: 5,
            })
        );
        assert_eq!(sub.try_recv(), TryRecvEvent::Empty);

        drop(bus);
        assert_eq!(sub.recv().await, None);
        assert_eq!(sub.try_recv(), TryRecvEvent::Closed);
    }
}
