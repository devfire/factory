//! `factory serve`: HTTP API and Web UI composition.

mod api_config;
mod identity;
mod integrations;
mod local_user;
mod prepared;
mod router;

use anyhow::{Context, Result};
use factory_api::serve_with_graceful_shutdown;
use secrecy::SecretString;
use tracing::{error, info};

use super::{McpOperatorArgs, ServeArgs, supervise};
pub(super) use prepared::prepare_http_server;

pub(crate) async fn run_serve(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: ServeArgs,
    mcp: McpOperatorArgs,
) -> Result<()> {
    let srv = prepare_http_server(database_url, auto_migrate, &opts, &mcp).await?;
    let bind = srv
        .listener
        .local_addr()
        .context("failed to read the server address")?;
    let mut bg_loops = srv.spawn_background_loops();
    let metrics_server = srv.metrics.start(srv.store, srv.clock)?;
    info!(%bind, "starting factory control-plane HTTP API & Web UI server");
    let drain_timeout = srv.drain_timeout;
    let served_fut = Box::pin(serve_with_graceful_shutdown(
        srv.listener,
        srv.router,
        srv.draining,
        drain_timeout,
        srv.cancel.clone(),
    ));
    let listener_done = srv.event_bus.listener_done();
    let main = async move {
        served_fut
            .await
            .context("control-plane HTTP server exited with error")
    };
    let (served, bg_loop_failed) =
        supervise(main, &mut bg_loops, &srv.cancel, &[listener_done]).await;
    srv.cancel.cancel();
    // Bounded join: background loops check cancellation between items, but
    // shutdown must never wait forever for one stuck loop.
    let join_res = tokio::time::timeout(drain_timeout, async {
        while let Some(res) = bg_loops.join_next().await {
            if let Err(err) = res {
                error!(error = %err, "control-plane background loop panicked");
            }
        }
    })
    .await;
    if join_res.is_err() {
        error!(
            ?drain_timeout,
            "control-plane background loops did not stop within the drain deadline"
        );
    }
    metrics_server.shutdown().await;
    if bg_loop_failed {
        anyhow::bail!(
            "control-plane background loop exited unexpectedly; shutting down for supervisor restart"
        );
    }
    served
}
