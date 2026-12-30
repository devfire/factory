//! PostgreSQL `LISTEN`/`NOTIFY` implementation of [`factory_core::events::EventBus`].
//!
//! A single dedicated [`PgListener`] connection per server process subscribes
//! to [`PG_EVENTS_CHANNEL`] and fans notifications out to all in-process SSE
//! streams via [`BroadcastEventBus`]. Transactional `pg_notify` calls in
//! `factory-store-pg` guarantee notifications are delivered only after commit
//! and work seamlessly across separate `serve` pods and `worker` replicas.

use std::sync::Arc;
use std::time::Duration;

use factory_core::error::SharedStoreError;
use factory_core::events::{BroadcastEventBus, ChangeEvent, ChangeSubscription, EventBus};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::db::map_sqlx_err;

/// PostgreSQL `LISTEN`/`NOTIFY` channel name for domain change notifications.
pub const PG_EVENTS_CHANNEL: &str = "factory_events";

/// Channel each process notifies itself on to prove its `LISTEN` still works.
const PG_HEARTBEAT_CHANNEL: &str = "factory_events_heartbeat";

/// How the listener proves it is still receiving. A connection can die without
/// an error (for example behind a NAT that dropped it), and nothing else would
/// tell live streams that they stopped hearing about changes.
#[derive(Debug, Clone, Copy)]
pub struct ListenerLiveness {
    /// How often this process sends a heartbeat.
    pub heartbeat: Duration,
    /// Silence longer than this replaces the listener and resyncs subscribers.
    pub timeout: Duration,
}

impl Default for ListenerLiveness {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(5),
            timeout: Duration::from_secs(20),
        }
    }
}

const RECONNECT_BACKOFF_INITIAL: Duration = Duration::from_millis(100);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// PostgreSQL-backed [`EventBus`] driven by one `PgListener` connection.
#[derive(Debug)]
pub struct PgEventBus {
    inner: BroadcastEventBus,
    /// Cancelled when the listener or heartbeat task ends (see
    /// [`EventBus::listener_done`]).
    listener_done: CancellationToken,
}

impl PgEventBus {
    /// Connects a dedicated [`PgListener`], registers `LISTEN` on
    /// [`PG_EVENTS_CHANNEL`], and spawns the fan-out task until `cancel` fires.
    ///
    /// Waiting for `LISTEN` before returning guarantees no events committed
    /// after `connect` resolves are missed.
    ///
    /// # Errors
    ///
    /// Returns [`SharedStoreError::Backend`] if the initial listener connection or
    /// `LISTEN` command fails.
    pub async fn connect(
        pool: PgPool,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>, SharedStoreError> {
        Self::connect_with_liveness(pool, cancel, ListenerLiveness::default()).await
    }

    /// [`PgEventBus::connect`] with explicit heartbeat timings.
    ///
    /// # Errors
    ///
    /// As [`PgEventBus::connect`].
    pub async fn connect_with_liveness(
        pool: PgPool,
        cancel: CancellationToken,
        liveness: ListenerLiveness,
    ) -> Result<Arc<Self>, SharedStoreError> {
        let listener = connect_listener(&pool).await.map_err(map_sqlx_err)?;

        let inner = BroadcastEventBus::default();
        let fanout = inner.clone();
        let listener_done = CancellationToken::new();

        let heartbeat_done = listener_done.clone();
        let heartbeat_pool = pool.clone();
        let heartbeat_cancel = cancel.clone();
        tokio::spawn(async move {
            run_heartbeat_loop(heartbeat_pool, liveness.heartbeat, heartbeat_cancel).await;
            heartbeat_done.cancel();
        });
        let listener_task_done = listener_done.clone();
        tokio::spawn(async move {
            run_listener_loop(pool, listener, fanout, liveness.timeout, cancel).await;
            listener_task_done.cancel();
        });

        Ok(Arc::new(Self {
            inner,
            listener_done,
        }))
    }
}

impl EventBus for PgEventBus {
    fn subscribe(&self) -> ChangeSubscription {
        self.inner.subscribe()
    }

    fn listener_done(&self) -> CancellationToken {
        self.listener_done.clone()
    }
}

async fn run_listener_loop(
    pool: PgPool,
    mut listener: PgListener,
    fanout: BroadcastEventBus,
    liveness_timeout: Duration,
    cancel: CancellationToken,
) {
    loop {
        let recv = tokio::select! {
            () = cancel.cancelled() => {
                info!(channel = PG_EVENTS_CHANNEL, "pg event listener shutting down");
                return;
            }
            res = tokio::time::timeout(liveness_timeout, listener.try_recv()) => res,
        };
        // Silence past the deadline is handled like any other listener error.
        let recv = recv.unwrap_or_else(|_| {
            Err(sqlx::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no heartbeat received",
            )))
        });

        match recv {
            Ok(Some(notification)) => {
                if notification.channel() == PG_HEARTBEAT_CHANNEL {
                    continue;
                }
                match serde_json::from_str::<ChangeEvent>(notification.payload()) {
                    Ok(event) => {
                        metrics::counter!("factory_event_bus_notifications_total").increment(1);
                        fanout.publish(event);
                    }
                    Err(err) => {
                        warn!(
                            channel = notification.channel(),
                            error = %err,
                            "ignoring malformed pg_notify payload"
                        );
                    }
                }
            }
            Ok(None) => {
                // `PgListener::try_recv` returns `Ok(None)` when the underlying
                // connection was lost and automatically re-established.
                metrics::counter!("factory_event_bus_resyncs_total").increment(1);
                info!(
                    channel = PG_EVENTS_CHANNEL,
                    "pg event listener reconnected; broadcasting resync"
                );
                fanout.publish(ChangeEvent::Resync);
            }
            Err(err) => {
                warn!(
                    channel = PG_EVENTS_CHANNEL,
                    error = %err,
                    "pg event listener error; reconnecting"
                );
                // Drop the failed listener before reconnecting so `try_recv`
                // can never be called again on a `PgListener` whose internal
                // connection is `None` (which would silently reconnect without
                // returning `Ok(None)` or broadcasting `Resync`).
                drop(listener);
                let Some(fresh) = reconnect_listener(&pool, &cancel).await else {
                    info!(
                        channel = PG_EVENTS_CHANNEL,
                        "pg event listener shutting down"
                    );
                    return;
                };
                listener = fresh;
                metrics::counter!("factory_event_bus_resyncs_total").increment(1);
                info!(
                    channel = PG_EVENTS_CHANNEL,
                    "pg event listener restored; broadcasting resync"
                );
                fanout.publish(ChangeEvent::Resync);
            }
        }
    }
}

/// Repeatedly opens a fresh [`PgListener`] with exponential backoff until it
/// succeeds or `cancel` fires.
async fn reconnect_listener(pool: &PgPool, cancel: &CancellationToken) -> Option<PgListener> {
    let mut backoff = RECONNECT_BACKOFF_INITIAL;

    loop {
        tokio::select! {
            () = cancel.cancelled() => return None,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(RECONNECT_BACKOFF_MAX);

        let attempt = tokio::select! {
            () = cancel.cancelled() => return None,
            res = connect_listener(pool) => res,
        };
        match attempt {
            Ok(fresh) => return Some(fresh),
            Err(reconnect_err) => {
                warn!(
                    channel = PG_EVENTS_CHANNEL,
                    error = %reconnect_err,
                    next_backoff_ms = backoff.as_millis(),
                    "pg event listener reconnect attempt failed"
                );
            }
        }
    }
}

async fn connect_listener(pool: &PgPool) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener
        .listen_all([PG_EVENTS_CHANNEL, PG_HEARTBEAT_CHANNEL])
        .await?;
    Ok(listener)
}

async fn run_heartbeat_loop(pool: PgPool, every: Duration, cancel: CancellationToken) {
    let mut ticker = tokio::time::interval(every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticker.tick() => {}
        }
        if let Err(err) = sqlx::query("SELECT pg_notify($1, '')")
            .bind(PG_HEARTBEAT_CHANNEL)
            .execute(&pool)
            .await
        {
            warn!(error = %err, "pg event heartbeat failed");
        }
    }
}
