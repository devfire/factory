//! The `LISTEN` connection proves itself with heartbeats instead of having
//! every live stream re-read on a timer.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use factory_core::events::{ChangeEvent, EventBus, TryRecvEvent};
use factory_store_pg::{ListenerLiveness, PgEventBus};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

#[sqlx::test(migrations = "./migrations")]
async fn heartbeats_keep_a_quiet_listener_and_stay_internal(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect_with_liveness(
        pool,
        cancel.clone(),
        ListenerLiveness {
            heartbeat: Duration::from_millis(50),
            timeout: Duration::from_millis(500),
        },
    )
    .await
    .unwrap();
    let mut changes = bus.subscribe();

    tokio::time::sleep(Duration::from_millis(1500)).await;

    assert_eq!(changes.try_recv(), TryRecvEvent::Empty);
    cancel.cancel();
}

#[sqlx::test(migrations = "./migrations")]
async fn silence_replaces_the_listener_and_resyncs(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect_with_liveness(
        pool,
        cancel.clone(),
        ListenerLiveness {
            // One heartbeat at startup, then none within the test.
            heartbeat: Duration::from_secs(3600),
            timeout: Duration::from_millis(200),
        },
    )
    .await
    .unwrap();
    let mut changes = bus.subscribe();

    let event = tokio::time::timeout(Duration::from_secs(10), changes.recv())
        .await
        .unwrap();

    assert_eq!(event, Some(ChangeEvent::Resync));
    cancel.cancel();
}
