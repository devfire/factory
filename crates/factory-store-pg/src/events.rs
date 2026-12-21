//! PostgreSQL `LISTEN`/`NOTIFY` implementation of [`factory_core::events::EventBus`].
//!
//! A single dedicated [`PgListener`] connection per server process subscribes
//! to [`PG_EVENTS_CHANNEL`] and fans notifications out to all in-process SSE
//! streams via [`BroadcastEventBus`]. Transactional `pg_notify` calls in
//! `factory-store-pg` guarantee notifications are delivered only after commit
//! and work seamlessly across separate `serve` pods and `worker` replicas.

use std::sync::Arc;
use std::time::Duration;

use factory_core::error::StoreError;
use factory_core::events::{BroadcastEventBus, ChangeEvent, ChangeSubscription, EventBus};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::db::map_sqlx_err;

/// PostgreSQL `LISTEN`/`NOTIFY` channel name for domain change notifications.
pub const PG_EVENTS_CHANNEL: &str = "factory_events";

const RECONNECT_BACKOFF_INITIAL: Duration = Duration::from_millis(100);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// PostgreSQL-backed [`EventBus`] driven by one `PgListener` connection.
#[derive(Debug)]
pub struct PgEventBus {
    inner: BroadcastEventBus,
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
    /// Returns [`StoreError::Backend`] if the initial listener connection or
    /// `LISTEN` command fails.
    pub async fn connect(pool: PgPool, cancel: CancellationToken) -> Result<Arc<Self>, StoreError> {
        let mut listener = PgListener::connect_with(&pool)
            .await
            .map_err(map_sqlx_err)?;
        listener
            .listen(PG_EVENTS_CHANNEL)
            .await
            .map_err(map_sqlx_err)?;

        let inner = BroadcastEventBus::default();
        let fanout = inner.clone();

        tokio::spawn(async move {
            run_listener_loop(pool, listener, fanout, cancel).await;
        });

        Ok(Arc::new(Self { inner }))
    }
}

impl EventBus for PgEventBus {
    fn subscribe(&self) -> ChangeSubscription {
        self.inner.subscribe()
    }
}

async fn run_listener_loop(
    pool: PgPool,
    mut listener: PgListener,
    fanout: BroadcastEventBus,
    cancel: CancellationToken,
) {
    let mut backoff = RECONNECT_BACKOFF_INITIAL;

    loop {
        let recv = tokio::select! {
            () = cancel.cancelled() => {
                info!(channel = PG_EVENTS_CHANNEL, "pg event listener shutting down");
                return;
            }
            res = listener.try_recv() => res,
        };

        match recv {
            Ok(Some(notification)) => {
                backoff = RECONNECT_BACKOFF_INITIAL;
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
                backoff = RECONNECT_BACKOFF_INITIAL;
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
                    backoff_ms = backoff.as_millis(),
                    "pg event listener error; reconnecting"
                );
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(RECONNECT_BACKOFF_MAX);

                match connect_listener(&pool).await {
                    Ok(fresh) => {
                        listener = fresh;
                        backoff = RECONNECT_BACKOFF_INITIAL;
                        metrics::counter!("factory_event_bus_resyncs_total").increment(1);
                        info!(
                            channel = PG_EVENTS_CHANNEL,
                            "pg event listener restored; broadcasting resync"
                        );
                        fanout.publish(ChangeEvent::Resync);
                    }
                    Err(reconnect_err) => {
                        warn!(
                            channel = PG_EVENTS_CHANNEL,
                            error = %reconnect_err,
                            "pg event listener reconnect attempt failed"
                        );
                    }
                }
            }
        }
    }
}

async fn connect_listener(pool: &PgPool) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(PG_EVENTS_CHANNEL).await?;
    Ok(listener)
}
