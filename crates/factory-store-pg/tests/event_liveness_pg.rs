//! The `LISTEN` connection proves itself with heartbeats instead of having
//! every live stream re-read on a timer.

#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::time::Duration;

use factory_core::events::{ChangeEvent, EventBus, TryRecvEvent};
use factory_store_pg::{ListenerLiveness, PG_EVENTS_CHANNEL, PgEventBus};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[sqlx::test(migrations = "./migrations")]
async fn heartbeats_keep_a_quiet_listener_and_stay_internal(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect_with_liveness(
        pool,
        cancel.clone(),
        ListenerLiveness {
            heartbeat: Duration::from_millis(50),
            // 5s (10x the heartbeat, well above a ~0.5s CI stall) so a
            // scheduling hiccup cannot spuriously trip the silence
            // timeout and emit a Resync.
            timeout: Duration::from_secs(5),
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

/// Minimal TCP proxy that can sever active connections and stall new ones to
/// simulate a PostgreSQL network partition or failover.
struct FaultyTcpProxy {
    addr: SocketAddr,
    state_tx: watch::Sender<(bool, u64)>,
    shutdown: CancellationToken,
}

impl FaultyTcpProxy {
    async fn start(upstream: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (state_tx, state_rx) = watch::channel((true, 0_u64));
        let shutdown = CancellationToken::new();
        let accept_shutdown = shutdown.clone();

        tokio::spawn(async move {
            loop {
                let (mut inbound, _) = tokio::select! {
                    () = accept_shutdown.cancelled() => return,
                    res = listener.accept() => match res {
                        Ok(pair) => pair,
                        Err(_) => return,
                    },
                };
                let upstream = upstream.clone();
                let mut rx = state_rx.clone();
                let conn_shutdown = accept_shutdown.clone();

                tokio::spawn(async move {
                    // Wait until the proxy is open before connecting upstream.
                    let epoch = loop {
                        let (up, epoch) = *rx.borrow_and_update();
                        if up {
                            break epoch;
                        }
                        tokio::select! {
                            () = conn_shutdown.cancelled() => return,
                            res = rx.changed() => {
                                if res.is_err() {
                                    return;
                                }
                            }
                        }
                    };

                    let Ok(mut outbound) = TcpStream::connect(&upstream).await else {
                        return;
                    };

                    let cut = async {
                        loop {
                            let (up, current_epoch) = *rx.borrow_and_update();
                            if !up || current_epoch != epoch {
                                return;
                            }
                            if rx.changed().await.is_err() {
                                return;
                            }
                        }
                    };

                    tokio::select! {
                        () = conn_shutdown.cancelled() => {}
                        () = cut => {}
                        _ = copy_bidirectional(&mut inbound, &mut outbound) => {}
                    }
                });
            }
        });

        Self {
            addr,
            state_tx,
            shutdown,
        }
    }

    fn cut(&self) {
        self.state_tx.send_modify(|(up, epoch)| {
            *up = false;
            *epoch += 1;
        });
    }

    fn restore(&self) {
        self.state_tx.send_modify(|(up, _)| {
            *up = true;
        });
    }
}

impl Drop for FaultyTcpProxy {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn assert_resync_after_outage(direct_pool: &PgPool, outage: Duration) {
    let base_opts = direct_pool.connect_options();
    let upstream = format!("{}:{}", base_opts.get_host(), base_opts.get_port());
    let proxy = FaultyTcpProxy::start(upstream).await;

    let proxied_opts = (*base_opts)
        .clone()
        .host("127.0.0.1")
        .port(proxy.addr.port());
    let proxied_pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(1))
        .connect_with(proxied_opts)
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect_with_liveness(
        proxied_pool.clone(),
        cancel.clone(),
        ListenerLiveness {
            heartbeat: Duration::from_millis(100),
            timeout: Duration::from_secs(20),
        },
    )
    .await
    .unwrap();
    let mut changes = bus.subscribe();

    // Let the listener settle on the proxied connection before cutting it.
    tokio::time::sleep(Duration::from_millis(150)).await;

    proxy.cut();
    tokio::time::sleep(outage).await;

    // Emit a domain notification directly to Postgres while the listener is disconnected.
    let payload = serde_json::to_string(&ChangeEvent::TaskReady).unwrap();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PG_EVENTS_CHANNEL)
        .bind(payload)
        .execute(direct_pool)
        .await
        .unwrap();

    proxy.restore();

    let event = tokio::time::timeout(Duration::from_secs(5), changes.recv())
        .await
        .unwrap_or_else(|_| panic!("expected Resync after {outage:?} outage"));

    assert_eq!(
        event,
        Some(ChangeEvent::Resync),
        "expected Resync after {outage:?} outage"
    );

    cancel.cancel();
    proxied_pool.close().await;
}

#[sqlx::test(migrations = "./migrations")]
async fn outage_across_reconnect_attempts_still_broadcasts_resync(pool: PgPool) {
    // Outages between 2 s and 4 s span `try_recv`'s first 1 s failure,
    // `connect_listener`'s 1 s failure, and the subsequent reconnect window
    // where calling `try_recv` on the old listener used to reconnect silently.
    tokio::join!(
        assert_resync_after_outage(&pool, Duration::from_millis(2200)),
        assert_resync_after_outage(&pool, Duration::from_millis(2500)),
        assert_resync_after_outage(&pool, Duration::from_millis(3000)),
        assert_resync_after_outage(&pool, Duration::from_millis(3800)),
    );
}
