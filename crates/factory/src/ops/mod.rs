//! Operational subcommands: database admin, `serve`, `worker` and `dev`.

mod metrics;
mod serve;
mod worker;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use factory_api::serve_with_graceful_shutdown;
use factory_core::identity::{IdentityStore, TenantRole};
use factory_core::ports::SystemClock;
use factory_store_pg::PgStore;
use secrecy::{ExposeSecret, SecretString};
use sqlx::Executor;
use sqlx::postgres::PgPoolOptions;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{ServeArgs, WorkerArgs};
use metrics::MetricsListener;
use serve::prepare_http_server;
use worker::build_worker;

pub(crate) use metrics::{ServeMetricsArgs, WorkerMetricsArgs};
pub(crate) use serve::run_serve;
pub(crate) use worker::{parse_provider, run_worker};

pub(super) async fn connect_pg_store(
    database_url: &SecretString,
    auto_migrate: bool,
) -> Result<Arc<PgStore>> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(600))
        .max_lifetime(Duration::from_secs(1800))
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                conn.execute(
                    "SET statement_timeout = '30s'; SET lock_timeout = '10s'; SET idle_in_transaction_session_timeout = '30s'",
                )
                .await?;
                Ok(())
            })
        })
        .connect(database_url.expose_secret())
        .await
        .context("failed to connect to PostgreSQL")?;
    let store = PgStore::new(pool);
    if auto_migrate {
        // Default migrates on startup: sqlx serializes concurrent migrators
        // with an advisory lock, and serving against a stale schema fails at
        // row-decode time. Pass --skip-migrations for DDL-less runtime roles.
        store.migrate().await.context("migration failed")?;
    }
    Ok(Arc::new(store))
}

/// Resolves the `(provider, subject)` of an offline grant.
fn grant_subject(
    github_user_id: Option<&str>,
    local_username: Option<&str>,
) -> Result<(&'static str, String)> {
    if let Some(username) = local_username {
        let username = factory_core::local_auth::normalize_username(username)
            .context("invalid --local-username (1-64 chars of [a-z0-9._-])")?;
        return Ok(("local", username));
    }
    let subject = github_user_id.unwrap_or_default().trim();
    if subject.is_empty() || !subject.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!(
            "--github-user-id must be a numeric GitHub user id (logins are mutable and cannot be granted)"
        );
    }
    Ok(("github", subject.to_owned()))
}

/// `factory tenant grant` — offline break-glass grant (DB-only, no HTTP).
pub(crate) async fn run_tenant_grant(
    database_url: &SecretString,
    auto_migrate: bool,
    tenant_ref: &str,
    github_user_id: Option<&str>,
    local_username: Option<&str>,
    role: &str,
) -> Result<()> {
    let role = TenantRole::parse(role.trim().to_ascii_lowercase().as_str())
        .with_context(|| format!("invalid role `{role}` (expected owner, admin, or member)"))?;
    let (provider, subject) = grant_subject(github_user_id, local_username)?;
    let store = connect_pg_store(database_url, auto_migrate).await?;
    let user_id = store
        .grant_tenant_access(
            tenant_ref,
            provider,
            &subject,
            role,
            factory_core::ports::Clock::now(&SystemClock),
        )
        .await
        .context("tenant grant failed")?;
    println!(
        "Granted {role:?} on tenant `{tenant_ref}` to {provider} user {subject} (user_id {user_id})"
    );
    Ok(())
}

pub(crate) async fn run_migrate(database_url: &SecretString) -> Result<()> {
    connect_pg_store(database_url, true).await?;
    info!("migrations applied successfully");
    Ok(())
}

pub(crate) async fn run_dev(
    database_url: &SecretString,
    auto_migrate: bool,
    serve_opts: ServeArgs,
    worker_opts: WorkerArgs,
) -> Result<()> {
    let sandbox = worker_opts.sandbox.resolve(&worker_opts.bwrap_bin).await?;
    let srv = prepare_http_server(database_url, auto_migrate, &serve_opts).await?;
    let worker_drain_timeout = Duration::from_secs(worker_opts.worker_drain_timeout_secs.get());
    let dev_loopback = serve_opts.bind.ip().is_loopback();
    let mut bg_loops = srv.spawn_background_loops();
    let metrics_server = srv.metrics.start(srv.store.clone(), srv.clock.clone())?;
    let (worker, wid) = build_worker(
        worker_opts,
        srv.store,
        srv.clock,
        dev_loopback,
        sandbox,
        srv.event_bus,
    )?;

    info!(bind = %serve_opts.bind, worker_id = %wid, "starting factory dev (API + Web UI + worker)");

    let srv_cancel = srv.cancel.clone();
    let srv_fut = async move {
        let res = serve_with_graceful_shutdown(
            srv.listener,
            srv.router,
            srv.draining,
            srv.drain_timeout,
            srv_cancel.clone(),
        )
        .await;
        srv_cancel.cancel();
        res.context("HTTP server exited with error")
    };
    let wrk_cancel = srv.cancel.clone();
    let wrk_fut = async move {
        let mut run_fut = Box::pin(worker.run_until_cancelled(wrk_cancel.clone()));
        let res = tokio::select! {
            r = &mut run_fut => r.context("worker loop failed"),
            // The worker bounds its own drain (cancelling + requeueing
            // in-flight tasks at the deadline); this outer bound only
            // guards against the worker itself hanging.
            () = wrk_cancel.cancelled() => tokio::time::timeout(
                worker_drain_timeout + Duration::from_secs(10),
                run_fut,
            )
                .await
                .context("worker drain deadline expired")?
                .context("worker loop failed during drain"),
        };
        wrk_cancel.cancel();
        res
    };

    let (srv_res, wrk_res) = tokio::join!(srv_fut, wrk_fut);
    while let Some(res) = bg_loops.join_next().await {
        if let Err(err) = res {
            tracing::error!(error = %err, "control-plane background loop panicked");
        }
    }
    metrics_server.shutdown().await;
    srv_res?;
    wrk_res?;
    info!("factory dev drained cleanly");
    Ok(())
}

pub(super) fn spawn_shutdown_signal_listener(cancel: CancellationToken) {
    tokio::spawn(async move {
        let ctrl_c = async {
            if let Err(err) = tokio::signal::ctrl_c().await {
                warn!(error = %err, "failed to install Ctrl-C signal handler");
                std::future::pending::<()>().await;
            }
        };

        #[cfg(unix)]
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    let _ = sigterm.recv().await;
                }
                Err(err) => {
                    warn!(error = %err, "failed to install SIGTERM signal handler");
                    std::future::pending::<()>().await;
                }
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
