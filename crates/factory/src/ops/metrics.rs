//! Prometheus listener shared by `serve`, `worker` and `dev`. It has no
//! authentication, so it is separate from the application listener and binds
//! loopback by default.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use factory_core::ports::{Clock, QueueStats, QueueStatsStore};
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// How often queue gauges are sampled and histogram buffers are drained.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);
const QUEUE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, clap::Args)]
pub(crate) struct ServeMetricsArgs {
    /// Address of the unauthenticated Prometheus `/metrics` listener of
    /// `serve` and `dev`, separate from `--bind`. Keep it private.
    #[arg(long, env = "FACTORY_METRICS_BIND", default_value = "127.0.0.1:9464")]
    pub metrics_bind: SocketAddr,
}

#[derive(Debug, clap::Args)]
pub(crate) struct WorkerMetricsArgs {
    /// Address of the unauthenticated Prometheus `/metrics` listener of
    /// `worker`. Keep it private. Additional workers on one host each need
    /// their own port (`:0` picks a free one and logs it). `dev` ignores
    /// this and serves every metric on `--metrics-bind`.
    #[arg(
        long,
        env = "FACTORY_WORKER_METRICS_BIND",
        default_value = "127.0.0.1:9465"
    )]
    pub worker_metrics_bind: SocketAddr,
}

/// A bound listener with the process-global recorder installed, so that
/// metrics recorded from here on are kept. Not yet accepting scrapes.
pub(super) struct MetricsListener {
    listener: TcpListener,
    handle: PrometheusHandle,
}

/// The running listener. Dropping it aborts its tasks.
pub(super) struct MetricsServer {
    stop: CancellationToken,
    tasks: JoinSet<()>,
}

impl MetricsListener {
    /// Binds `addr` (failing startup if it is taken) and installs the recorder.
    /// `setting` names the flag and variable that choose the address.
    pub(super) async fn bind(addr: SocketAddr, setting: &str) -> Result<Self> {
        let listener = TcpListener::bind(addr).await.with_context(|| {
            format!("failed to bind metrics listener {addr}; choose another with {setting}")
        })?;
        let handle = factory_web::install_prometheus_recorder()
            .context("failed to install Prometheus metrics recorder")?;
        Ok(Self { listener, handle })
    }

    /// Serves scrapes and samples the queue until [`MetricsServer::shutdown`].
    pub(super) fn start(
        self,
        queue: Arc<dyn QueueStatsStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<MetricsServer> {
        let Self { listener, handle } = self;
        let addr = listener
            .local_addr()
            .context("failed to read metrics listener address")?;
        if !addr.ip().is_loopback() {
            warn!(%addr, "unauthenticated metrics listener bound beyond loopback; restrict access to it");
        }
        let stop = CancellationToken::new();
        let mut tasks = JoinSet::new();
        let router = factory_web::metrics_router(handle.clone());
        let server_stop = stop.clone();
        tasks.spawn(async move {
            let server =
                axum::serve(listener, router).with_graceful_shutdown(server_stop.cancelled_owned());
            if let Err(err) = server.await {
                error!(error = %err, "metrics listener failed");
            }
        });
        let refresh_stop = stop.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
            loop {
                tokio::select! {
                    biased;
                    () = refresh_stop.cancelled() => break,
                    _ = ticker.tick() => {
                        handle.run_upkeep();
                        record_queue_stats(queue.as_ref(), clock.now()).await;
                    }
                }
            }
        });
        info!(%addr, "metrics listener started");
        Ok(MetricsServer { stop, tasks })
    }
}

impl MetricsServer {
    /// Call after the role has drained, so the drain itself can be scraped.
    pub(super) async fn shutdown(mut self) {
        self.stop.cancel();
        let joined = tokio::time::timeout(SHUTDOWN_TIMEOUT, async {
            while let Some(task) = self.tasks.join_next().await {
                if let Err(err) = task {
                    error!(error = %err, "metrics task failed");
                }
            }
        })
        .await;
        if joined.is_err() {
            warn!("metrics listener did not stop in time; aborting it");
            self.tasks.shutdown().await;
        }
    }
}

/// Sets the queue gauges. A failed sample reads `NaN` rather than a stale value.
async fn record_queue_stats(queue: &dyn QueueStatsStore, now: DateTime<Utc>) {
    let sample = match tokio::time::timeout(QUEUE_QUERY_TIMEOUT, queue.queue_stats(now)).await {
        Ok(result) => result.map_err(anyhow::Error::from),
        Err(elapsed) => Err(anyhow::Error::from(elapsed)),
    };
    let (depth, age_seconds, leases) = match sample {
        Ok(QueueStats {
            ready_tasks,
            oldest_ready_age,
            active_leases,
        }) => (
            gauge_value(ready_tasks),
            oldest_ready_age.as_secs_f64(),
            gauge_value(active_leases),
        ),
        Err(err) => {
            warn!(error = %err, "failed to sample queue metrics");
            metrics::counter!("factory_queue_sample_failures_total").increment(1);
            (f64::NAN, f64::NAN, f64::NAN)
        }
    };
    metrics::gauge!("factory_queue_depth").set(depth);
    metrics::gauge!("factory_queue_oldest_task_age_seconds").set(age_seconds);
    metrics::gauge!("factory_leases_active").set(leases);
}

fn gauge_value(count: u64) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}
