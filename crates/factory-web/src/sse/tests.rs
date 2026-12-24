//! Revalidation and slow-consumer behaviour of the shared stream loop.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use axum::response::sse::Event;
use factory_api::auth::hash_session_token;
use factory_api::services::stream::{
    SSE_CHANNEL_CAPACITY, SSE_ERROR_BACKOFF_INITIAL, SSE_ERROR_BACKOFF_MAX, SSE_REVALIDATE_GRACE,
    SSE_REVALIDATE_INTERVAL,
};
use factory_core::events::BroadcastEventBus;
use factory_core::identity::IdentityStore;
use factory_core::ports::Clock;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::test_support::{FakeStore, FixedClock, TEST_SESSION_TOKEN, build_list_loop};

#[tokio::test(start_paused = true)]
async fn sse_send_times_out_for_slow_consumer() {
    let bus = BroadcastEventBus::default();
    let cancel = CancellationToken::new();
    let store = Arc::new(FakeStore::new(vec![], vec![]));
    let (mut sse, _body, _auth) = build_list_loop(store, &bus, cancel, None, Duration::ZERO).await;
    // Fill the bounded channel without polling the body stream:
    // the consumer is stalled.
    for _ in 0..SSE_CHANNEL_CAPACITY {
        assert!(sse.send(Ok(Event::default().data("x"))).await);
    }
    // The next send must disconnect within SSE_SEND_TIMEOUT rather
    // than blocking indefinitely.
    assert!(!sse.send(Ok(Event::default().data("overflow"))).await);
}

#[tokio::test(start_paused = true)]
async fn transient_session_check_error_keeps_the_stream_but_revocation_closes_it() {
    let store = Arc::new(FakeStore::new(vec![], vec![]));
    let bus = BroadcastEventBus::default();
    let cancel = CancellationToken::new();
    let (mut sse, _body, _auth) =
        build_list_loop(store.clone(), &bus, cancel, None, Duration::ZERO).await;

    store.identity.fail_next_resolve_sessions(1);
    tokio::time::advance(SSE_REVALIDATE_INTERVAL).await;
    assert!(sse.revalidate_if_due().await);

    store
        .identity
        .revoke_session(&hash_session_token(TEST_SESSION_TOKEN), FixedClock.now())
        .await
        .unwrap();
    // The retry comes after the backoff, not after a full interval.
    tokio::time::advance(SSE_ERROR_BACKOFF_INITIAL).await;
    assert!(!sse.revalidate_if_due().await);
}

#[tokio::test(start_paused = true)]
async fn unanswered_session_checks_close_the_stream_after_the_grace_period() {
    let store = Arc::new(FakeStore::new(vec![], vec![]));
    let bus = BroadcastEventBus::default();
    let cancel = CancellationToken::new();
    let (mut sse, _body, _auth) =
        build_list_loop(store.clone(), &bus, cancel, None, Duration::ZERO).await;

    store.identity.fail_next_resolve_sessions(usize::MAX);
    tokio::time::advance(SSE_REVALIDATE_INTERVAL).await;
    let outage_started = Instant::now();
    while sse.revalidate_if_due().await {
        tokio::time::advance(SSE_ERROR_BACKOFF_MAX).await;
    }
    assert_eq!(outage_started.elapsed(), SSE_REVALIDATE_GRACE);
}
