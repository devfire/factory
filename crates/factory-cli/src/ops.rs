use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use factory_api::auth::ApiKeyStore;
use factory_api::{ApiConfig, ApiState, ReadinessCheck, build_router, serve_with_graceful_shutdown};
use factory_core::error::StoreError;
use factory_core::ids::WorkerId;
use factory_core::ports::SystemClock;
use factory_core::worker::{Worker, WorkerConfig};
use factory_harness::{BubblewrapConfig, BubblewrapRunner};
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

pub(crate) struct ServeOptions {
    pub database_url: String,
    pub bind: SocketAddr,
    pub api_keys: String,
    pub allow_local_repos: bool,
    pub max_concurrency: usize,
    pub drain_timeout_secs: u64,
}

struct PgStoreReadiness(Arc<PgStore>);

#[async_trait]
impl ReadinessCheck for PgStoreReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        self.0.ping().await
    }
}

async fn connect_pg_store(database_url: &str) -> Result<Arc<PgStore>> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    Ok(Arc::new(PgStore::new(pool)))
}

pub(crate) async fn run_migrate(database_url: &str) -> Result<()> {
    let store = connect_pg_store(database_url).await?;
    store.migrate().await.context("migration failed")?;
    info!("migrations applied successfully");
    Ok(())
}

pub(crate) async fn run_serve(opts: ServeOptions) -> Result<()> {
    let api_keys_secret = SecretString::from(opts.api_keys);
    let api_keys = Arc::new(
        ApiKeyStore::from_spec(&api_keys_secret)
            .context("invalid or empty FACTORY_API_KEYS (refusing to start fail-open)")?,
    );

    if !opts.bind.ip().is_loopback() {
        warn!(
            bind = %opts.bind,
            "binding plaintext HTTP server to a non-loopback address; terminate TLS in front of this server so Bearer tokens are never exposed on the wire"
        );
    }

    let store = connect_pg_store(&opts.database_url).await?;
    let clock = Arc::new(SystemClock);
    let draining = Arc::new(AtomicBool::new(false));
    let drain_timeout = Duration::from_secs(opts.drain_timeout_secs.max(1));

    let config = ApiConfig {
        allow_local_repos: opts.allow_local_repos,
        max_concurrency: opts.max_concurrency.max(1),
        drain_timeout,
        ..ApiConfig::default()
    };

    let state = ApiState {
        run_store: store.clone(),
        artifact_store: store.clone(),
        clock,
        readiness: Arc::new(PgStoreReadiness(store)),
        api_keys,
        config,
        draining: Arc::clone(&draining),
    };

    let router = build_router(state);
    let listener = TcpListener::bind(opts.bind)
        .await
        .with_context(|| format!("failed to bind HTTP listener on {}", opts.bind))?;

    let cancel = CancellationToken::new();
    spawn_shutdown_signal_listener(cancel.clone());

    info!(
        bind = %opts.bind,
        allow_local_repos = opts.allow_local_repos,
        max_concurrency = opts.max_concurrency,
        drain_timeout_secs = opts.drain_timeout_secs,
        "starting factory control-plane HTTP API server"
    );

    serve_with_graceful_shutdown(listener, router, draining, drain_timeout, cancel)
        .await
        .context("control-plane HTTP server exited with error")
}

pub(crate) async fn run_worker(
    database_url: &str,
    worker_id: Option<String>,
    concurrency: usize,
    omp_bin: Option<PathBuf>,
    bwrap_bin: PathBuf,
) -> Result<()> {
    let store = connect_pg_store(database_url).await?;
    let clock = Arc::new(SystemClock);

    let wid_raw = worker_id.unwrap_or_else(|| format!("worker-{}", Uuid::new_v4()));
    let wid = WorkerId::parse(&wid_raw).context("invalid worker_id")?;
    let max_concurrent_tasks =
        NonZeroUsize::new(concurrency).context("concurrency must be >= 1")?;

    let mut bwrap_cfg = BubblewrapConfig {
        bwrap_bin,
        ..BubblewrapConfig::default()
    };
    if let Some(omp) = omp_bin {
        bwrap_cfg.omp_bin = omp;
    }
    let harness = Arc::new(BubblewrapRunner::new(bwrap_cfg));

    let mut wcfg = WorkerConfig::default_for(wid.clone());
    wcfg.max_concurrent_tasks = max_concurrent_tasks;

    let worker = Worker::new(wcfg, store.clone(), store.clone(), harness, clock);
    let cancel = CancellationToken::new();
    spawn_shutdown_signal_listener(cancel.clone());

    info!(worker_id = %wid, concurrency, "starting factory worker");
    worker
        .run_until_cancelled(cancel)
        .await
        .context("worker loop failed")?;
    info!("worker drained cleanly");
    Ok(())
}

fn spawn_shutdown_signal_listener(cancel: CancellationToken) {
    tokio::spawn(async move {
        let ctrl_c = async {
            if let Err(err) = tokio::signal::ctrl_c().await {
                warn!(error = %err, "failed to install Ctrl-C signal handler");
                std::future::pending::<()>().await;
            }
        };

        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sigterm) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sigterm.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {},
            () = terminate => {},
        }
        info!("shutdown signal received");
        cancel.cancel();
    });
}
