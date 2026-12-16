use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use factory_core::ids::{IdempotencyKey, RunId, WorkerId};
use factory_core::model::{ApprovalDecision, CreateRunRequest, RunLimits};
use factory_core::ports::{ArtifactStore, Clock, RunStore, SystemClock};
use factory_core::worker::{Worker, WorkerConfig};
use factory_harness::{BubblewrapConfig, BubblewrapRunner};
use factory_store_pg::PgStore;
use sqlx::postgres::PgPoolOptions;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "factory", about = "Dark Software Factory single binary")]
struct Cli {
    /// PostgreSQL connection string (or DATABASE_URL env var).
    #[arg(long, env = "DATABASE_URL")]
    database_url: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run embedded PostgreSQL schema migrations.
    Migrate,
    /// Start an active-active task worker replica.
    Worker {
        #[arg(long)]
        worker_id: Option<String>,
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        #[arg(long)]
        omp_bin: Option<PathBuf>,
        #[arg(long, default_value = "/usr/bin/bwrap")]
        bwrap_bin: PathBuf,
    },
    /// Submit a new workflow run.
    Run {
        #[arg(long)]
        repo: String,
        #[arg(long)]
        base_commit: String,
        #[arg(long)]
        prompt: String,
        #[arg(long, default_value = "walking-skeleton")]
        workflow_name: String,
        #[arg(long)]
        model: Option<String>,
        /// Verification command tokens (e.g. --verify cargo --verify test).
        #[arg(long)]
        verify: Vec<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long, default_value_t = 25.0)]
        max_cost_usd: f64,
    },
    /// Show run status, tasks, and pending approval metadata.
    Status {
        run_id: Uuid,
    },
    /// Print the latest generated plan.md artifact for a run.
    Plan {
        run_id: Uuid,
    },
    /// Approve a pending plan gate.
    Approve {
        run_id: Uuid,
        #[arg(long)]
        reviewer: String,
        #[arg(long)]
        comment: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Reject a pending plan gate with feedback (loops back to DraftPlan).
    Reject {
        run_id: Uuid,
        #[arg(long)]
        reviewer: String,
        #[arg(long)]
        feedback: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Print the append-only run_events timeline for a run.
    Events {
        run_id: Uuid,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&cli.database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    let store = Arc::new(PgStore::new(pool));
    let clock = Arc::new(SystemClock);

    match cli.command {
        Commands::Migrate => {
            store.migrate().await.context("migration failed")?;
            info!("migrations applied successfully");
        }
        Commands::Worker {
            worker_id,
            concurrency,
            omp_bin,
            bwrap_bin,
        } => {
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
            let shutdown_token = cancel.clone();

            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    info!("shutdown signal received; draining in-flight tasks");
                    shutdown_token.cancel();
                }
            });

            info!(worker_id = %wid, concurrency, "starting factory worker");
            worker
                .run_until_cancelled(cancel)
                .await
                .context("worker loop failed")?;
            info!("worker drained cleanly");
        }
        Commands::Run {
            repo,
            base_commit,
            prompt,
            workflow_name,
            model,
            verify,
            idempotency_key,
            max_cost_usd,
        } => {
            let key_raw = idempotency_key.unwrap_or_else(|| format!("cli-{}", Uuid::new_v4()));
            let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
            let limits = RunLimits {
                max_cost_usd,
                ..RunLimits::default()
            };
            let run = store
                .create_run_idempotent(
                    &key,
                    &CreateRunRequest {
                        workflow_name,
                        workflow_yaml: "version: '1'\nmode: walking-skeleton\n".to_owned(),
                        repo_url: repo,
                        base_commit_sha: base_commit,
                        prompt,
                        verify_command: verify,
                        model,
                        limits,
                    },
                    clock.now(),
                )
                .await
                .context("failed to create run")?;
            println!("{}", serde_json::to_string_pretty(&run)?);
        }
        Commands::Status { run_id } => {
            let id = RunId::from_uuid(run_id);
            let run = store.get_run(id).await?;
            let tasks = store.list_tasks(id).await?;
            let approval = store.get_latest_approval(id).await?;
            let out = serde_json::json!({
                "run": run,
                "tasks": tasks,
                "latest_approval": approval,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Plan { run_id } => {
            let id = RunId::from_uuid(run_id);
            let Some(approval) = store.get_latest_approval(id).await? else {
                bail!("no approval request / plan artifact found for run {id}");
            };
            let artifact = store.get_artifact(approval.binding.plan_artifact_id).await?;
            println!(
                "# Approval {} (status: {}, sha256: {})\n",
                approval.id,
                approval.status.as_db_str(),
                artifact.sha256
            );
            println!("{}", String::from_utf8_lossy(&artifact.body));
        }
        Commands::Approve {
            run_id,
            reviewer,
            comment,
            idempotency_key,
        } => {
            let id = RunId::from_uuid(run_id);
            let key_raw = idempotency_key.unwrap_or_else(|| format!("approve-{}", Uuid::new_v4()));
            let key = IdempotencyKey::parse(&key_raw)?;
            let approval = store
                .decide_approval_idempotent(
                    &key,
                    id,
                    &reviewer,
                    &ApprovalDecision::Approve { comment },
                    clock.now(),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&approval)?);
        }
        Commands::Reject {
            run_id,
            reviewer,
            feedback,
            idempotency_key,
        } => {
            let id = RunId::from_uuid(run_id);
            let key_raw = idempotency_key.unwrap_or_else(|| format!("reject-{}", Uuid::new_v4()));
            let key = IdempotencyKey::parse(&key_raw)?;
            let approval = store
                .decide_approval_idempotent(
                    &key,
                    id,
                    &reviewer,
                    &ApprovalDecision::Reject { feedback },
                    clock.now(),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&approval)?);
        }
        Commands::Events { run_id } => {
            let id = RunId::from_uuid(run_id);
            let events = store.list_events(id, 0).await?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
    }

    Ok(())
}
