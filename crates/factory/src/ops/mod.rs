//! Operational subcommands: database admin, `serve`, `worker` and `dev`.

mod args;
mod metrics;
mod serve;
mod supervise;
mod trace_export;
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

use metrics::MetricsListener;
use serve::prepare_http_server;
use worker::build_worker;

pub(crate) use args::{DbArgs, McpOperatorArgs, ServeArgs, WorkerArgs};
pub(crate) use metrics::{ServeMetricsArgs, WorkerMetricsArgs};
pub(crate) use serve::run_serve;
use supervise::supervise;
use trace_export::{TraceExport, TraceExportOptions};
pub(crate) use worker::{parse_provider, run_worker};

pub(super) async fn connect_pg_store(
    database_url: &SecretString,
    auto_migrate: bool,
) -> Result<Arc<PgStore>> {
    if auto_migrate {
        // Migrations run on a dedicated connection with no statement/lock
        // timeouts: the runtime pool's 30s/10s limits would cancel any
        // longer migration, and lock_timeout would fail a second replica
        // waiting on sqlx's advisory lock. Default migrates on startup:
        // sqlx serializes concurrent migrators with an advisory lock, and
        // serving against a stale schema fails at row-decode time. Pass
        // --skip-migrations for DDL-less runtime roles.
        let migrate_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect(database_url.expose_secret())
            .await
            .context("failed to connect to PostgreSQL for migrations")?;
        PgStore::new(migrate_pool.clone())
            .migrate()
            .await
            .context("migration failed")?;
        migrate_pool.close().await;
    }
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(600))
        .max_lifetime(Duration::from_mins(30))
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
    Ok(Arc::new(PgStore::new(pool)))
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
    tenant_ref: &str,
    github_user_id: Option<&str>,
    local_username: Option<&str>,
    role: &str,
) -> Result<()> {
    let role = TenantRole::parse(role.trim().to_ascii_lowercase().as_str())
        .with_context(|| format!("invalid role `{role}` (expected owner, admin, or member)"))?;
    let (provider, subject) = grant_subject(github_user_id, local_username)?;
    // Break-glass must never migrate: upgrading the production schema as a
    // side effect would break older serve/worker replicas on restart.
    // Operators run factory migrate separately.
    let store = connect_pg_store(database_url, false).await?;
    let user_id = store
        .grant_tenant_access(
            tenant_ref,
            provider,
            &subject,
            role,
            factory_core::ports::Clock::now(&SystemClock),
        )
        .await
        .context("tenant grant failed; if the schema is too old, run factory migrate first")?;
    crate::terminal::print_untrusted(&format!(
        "Granted {role:?} on tenant `{tenant_ref}` to {provider} user {subject} (user_id {user_id})\n"
    ))?;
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
    mcp: McpOperatorArgs,
) -> Result<()> {
    let sandbox = worker_opts.sandbox.resolve(&worker_opts.bwrap_bin).await?;
    let srv = prepare_http_server(database_url, auto_migrate, &serve_opts, &mcp).await?;
    let worker_drain_timeout = Duration::from_secs(worker_opts.worker_drain_timeout_secs.get());
    let dev_loopback = serve_opts.bind.ip().is_loopback();
    let mut bg_loops = srv.spawn_background_loops();
    let metrics_server = srv.metrics.start(srv.store.clone(), srv.clock.clone())?;
    let trace_export = TraceExport::start(
        &TraceExportOptions {
            private_allowlist: worker_opts.otlp_private_allowlist.clone(),
            ca_cert: worker_opts.otlp_ca_cert.clone(),
            secrets: worker::decryption_ring(&worker_opts)?,
        },
        srv.store.clone(),
        srv.event_bus.clone(),
    )?;
    let listener_done = srv.event_bus.listener_done();
    let (worker, wid) = build_worker(
        worker_opts,
        &mcp,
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

    let main = async move {
        // `tokio::join!` awaits both futures to completion itself.
        let (srv_res, wrk_res) = tokio::join!(srv_fut, wrk_fut);
        srv_res?;
        wrk_res?;
        Ok(())
    };
    let (main_out, mut bg_loop_failed) = supervise(
        main,
        &mut bg_loops,
        &srv.cancel,
        &[trace_export.done_token(), listener_done],
    )
    .await;
    trace_export.stop().await;
    let joined = tokio::time::timeout(worker_drain_timeout + Duration::from_secs(10), async {
        while let Some(res) = bg_loops.join_next().await {
            if let Err(err) = res {
                bg_loop_failed = true;
                tracing::error!(error = %err, "control-plane background loop panicked");
            }
        }
    })
    .await;
    if joined.is_err() {
        tracing::error!("control-plane background loops did not stop within the drain deadline");
    }
    if bg_loop_failed {
        anyhow::bail!("background task exited unexpectedly; shutting down for supervisor restart");
    }
    metrics_server.shutdown().await;
    main_out?;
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
