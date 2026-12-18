#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod delay_store;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::ApiKeyStore;
use factory_api::{ApiConfig, ApiState, ReadinessCheck};
use factory_core::error::StoreError;
use factory_core::ports::Clock;
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

pub struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }
}

pub struct ToggleReadiness(pub Arc<AtomicBool>);
#[async_trait]
impl ReadinessCheck for ToggleReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        if self.0.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(StoreError::Backend {
                message: "db down".to_owned(),
                source: None,
            })
        }
    }
}

/// Returns a `PgStore` backed by a lazy pool that never connects unless a query is executed.
/// Use only for tests that exercise middleware/validation/OpenAPI without touching Postgres.
pub fn lazy_store() -> Arc<PgStore> {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused")
        .expect("valid lazy postgres url");
    Arc::new(PgStore::new(pool))
}

pub fn pg_store(pool: PgPool) -> Arc<PgStore> {
    Arc::new(PgStore::new(pool))
}

pub fn test_keys() -> Arc<ApiKeyStore> {
    Arc::new(
        ApiKeyStore::from_spec(&SecretString::from(
            "alice:alice-secret-token-12345678,bob:bob-secret-token-12345678".to_owned(),
        ))
        .unwrap(),
    )
}

pub fn api_state(store: Arc<PgStore>, allow_local_repos: bool) -> ApiState {
    api_state_with_readiness(
        store,
        allow_local_repos,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
    )
}

pub fn api_state_with_readiness(
    store: Arc<PgStore>,
    allow_local_repos: bool,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
) -> ApiState {
    ApiState {
        run_store: store.clone(),
        artifact_store: store.clone(),
        session_store: store.clone(),
        workflow_store: store,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(ready)),
        api_keys: test_keys(),
        config: ApiConfig {
            allow_local_repos,
            ..ApiConfig::default()
        },
        draining,
    }
}
