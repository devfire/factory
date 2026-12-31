//! Startup of the HTTP server up to (but not including) serving, plus the
//! control-plane background loops that run beside it. Shared by `serve` and `dev`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result};
use factory_api::services::backlog_dispatcher::BacklogDispatcher;
use factory_api::services::scheduler_loop::SchedulerLoop;
use factory_api::services::status_reporter::StatusReporter;
use factory_core::events::EventBus;
use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::ports::SystemClock;
use factory_store_pg::{PgEventBus, PgStore};
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use super::local_user::provision_local_user;
use super::router::{HttpRouter, build_http_router};
use crate::ops::{
    McpOperatorArgs, MetricsListener, ServeArgs, connect_pg_store, spawn_shutdown_signal_listener,
};

/// `--allow-local-repos` is a deployment-trusted escape hatch: with more
/// than one tenant, any tenant's run could reference host paths holding
/// other tenants' checkouts. Loud error-level warning at startup.
async fn warn_if_local_repos_multi_tenant(store: &PgStore, allow_local_repos: bool) {
    if !allow_local_repos {
        return;
    }
    match store.count_tenants().await {
        Ok(tenant_count) if tenant_count > 1 => {
            error!(
                tenant_count,
                "--allow-local-repos is enabled with multiple tenants: any tenant's run can \
                 reference host local paths (including other tenants' checkouts); incompatible \
                 with untrusted multi-tenancy"
            );
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "failed to count tenants for --allow-local-repos startup check");
        }
    }
}

pub(in crate::ops) struct PreparedHttpServer {
    pub(in crate::ops) store: Arc<PgStore>,
    pub(in crate::ops) event_bus: Arc<dyn EventBus>,
    pub(in crate::ops) clock: Arc<SystemClock>,
    forge: Option<Arc<dyn ForgeConnectApi>>,
    forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    public_base_url: Option<url::Url>,
    pub(in crate::ops) draining: Arc<AtomicBool>,
    pub(in crate::ops) drain_timeout: Duration,
    pub(in crate::ops) cancel: CancellationToken,
    pub(in crate::ops) router: axum::Router,
    pub(in crate::ops) listener: TcpListener,
    pub(in crate::ops) metrics: MetricsListener,
}

impl PreparedHttpServer {
    /// Spawns control-plane background loops (backlog dispatcher, status
    /// reporter, and scheduler) managed under one [`tokio::task::JoinSet`].
    pub(in crate::ops) fn spawn_background_loops(&self) -> tokio::task::JoinSet<()> {
        let mut loops = tokio::task::JoinSet::new();
        let dispatcher = BacklogDispatcher::new(
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::WorkItemStore>,
            Arc::clone(&self.store) as Arc<dyn factory_core::repository::RepositoryStore>,
            self.forge.clone(),
            Arc::clone(&self.clock) as Arc<dyn factory_core::ports::Clock>,
        );
        let cancel = self.cancel.clone();
        let changes = self.event_bus.subscribe();
        loops.spawn(async move {
            dispatcher.run_until_cancelled(changes, cancel).await;
        });
        let reporter = StatusReporter::new(
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::StatusOutboxStore>,
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::WebhookDeliveryStore>,
            self.forge_issues.clone(),
            self.public_base_url.clone(),
            Arc::clone(&self.clock) as Arc<dyn factory_core::ports::Clock>,
        );
        let cancel_rep = self.cancel.clone();
        let changes = self.event_bus.subscribe();
        loops.spawn(async move {
            reporter.run_until_cancelled(changes, cancel_rep).await;
        });
        let scheduler = SchedulerLoop::new(
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::ScheduleStore>,
            Arc::clone(&self.clock) as Arc<dyn factory_core::ports::Clock>,
        );
        let cancel_sched = self.cancel.clone();
        let changes = self.event_bus.subscribe();
        loops.spawn(async move {
            scheduler.run_until_cancelled(changes, cancel_sched).await;
        });
        loops
    }
}

pub(in crate::ops) async fn prepare_http_server(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: &ServeArgs,
    mcp: &McpOperatorArgs,
) -> Result<PreparedHttpServer> {
    // Before the store, so that nothing it records is lost.
    let metrics = MetricsListener::bind(
        opts.metrics.metrics_bind,
        "--metrics-bind / FACTORY_METRICS_BIND",
    )
    .await?;
    let store = connect_pg_store(database_url, auto_migrate).await?;
    warn_if_local_repos_multi_tenant(&store, opts.allow_local_repos).await;
    let clock = Arc::new(SystemClock);
    provision_local_user(&store, opts, &clock).await?;
    let draining = Arc::new(AtomicBool::new(false));
    let drain_timeout = Duration::from_secs(opts.drain_timeout_secs.get());
    let cancel = CancellationToken::new();
    let event_bus = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .context("failed to start PostgreSQL event listener")?;
    let HttpRouter {
        router,
        forge,
        forge_issues,
        public_base_url,
    } = build_http_router(
        opts,
        mcp,
        Arc::clone(&store),
        Arc::clone(&event_bus) as Arc<dyn EventBus>,
        Arc::clone(&clock),
        Arc::clone(&draining),
        cancel.clone(),
    )?;
    let listener = TcpListener::bind(opts.bind)
        .await
        .with_context(|| format!("failed to bind {}", opts.bind))?;
    spawn_shutdown_signal_listener(cancel.clone());
    Ok(PreparedHttpServer {
        store,
        event_bus,
        clock,
        forge,
        forge_issues,
        public_base_url,
        draining,
        drain_timeout,
        cancel,
        router,
        listener,
        metrics,
    })
}
