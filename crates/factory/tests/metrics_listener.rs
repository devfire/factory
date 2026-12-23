//! Runs the real `factory` binary and scrapes its metrics listeners.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{CommitSha, IdempotencyKey, WorkerId};
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{RunControlStore, RunWorkerStore};
use factory_store_pg::PgStore;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStderr, Command};

const DEADLINE: Duration = Duration::from_secs(60);

const WORKFLOW: &str = r#"
version: "1"
name: metrics-smoke
start_at: Verify
default_max_output_bytes: 1048576
states:
  Verify:
    type: task
    action:
      kind: command
      argv: []
      workspace: read_only
      network: disabled
    idempotency: safe_to_repeat
    end: true
"#;

struct Factory {
    child: Child,
    log: Lines<BufReader<ChildStderr>>,
}

impl Factory {
    fn spawn(args: &[&str], database_url: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_factory"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("DATABASE_URL", database_url)
            .env("FACTORY_GITHUB_CLIENT_ID", "test-client")
            .env("FACTORY_GITHUB_CLIENT_SECRET", "test-secret")
            .env("FACTORY_ALLOW_ANY_GITHUB_USER", "true")
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let log = BufReader::new(child.stderr.take().unwrap()).lines();
        Self { child, log }
    }

    /// Reads the JSON log until `message`, returning the event's `field`.
    async fn logged(&mut self, message: &str, field: &str) -> String {
        tokio::time::timeout(DEADLINE, async {
            while let Some(line) = self.log.next_line().await.unwrap() {
                let event: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                let text = |name: &str| {
                    event
                        .get("fields")
                        .and_then(|fields| fields.get(name))
                        .and_then(serde_json::Value::as_str)
                };
                if text("message") == Some(message) {
                    return text(field).unwrap().to_owned();
                }
            }
            panic!("process exited before logging {message:?}");
        })
        .await
        .unwrap_or_else(|_| panic!("never logged {message:?}"))
    }

    async fn metrics_address(&mut self) -> String {
        self.logged("metrics listener started", "addr").await
    }

    /// Sends SIGTERM and requires a clean exit, draining the log meanwhile.
    async fn terminate(mut self) {
        let pid = i32::try_from(self.child.id().unwrap()).unwrap();
        kill(Pid::from_raw(pid), Signal::SIGTERM).unwrap();
        let status = tokio::time::timeout(DEADLINE, async {
            while self.log.next_line().await.unwrap().is_some() {}
            self.child.wait().await.unwrap()
        })
        .await
        .expect("did not exit after SIGTERM");
        assert!(status.success(), "exit status {status}");
    }
}

/// Scrapes until every expected sample line is present.
async fn await_samples(address: &str, expected: &[&str]) -> String {
    let url = format!("http://{address}/metrics");
    let mut body = String::new();
    let found = tokio::time::timeout(DEADLINE, async {
        loop {
            body = reqwest::get(&url).await.unwrap().text().await.unwrap();
            if expected
                .iter()
                .all(|sample| body.lines().any(|line| line == *sample))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(found.is_ok(), "missing one of {expected:?} in:\n{body}");
    body
}

async fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

async fn create_run(store: &PgStore, repo: &Path, key: &str) {
    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(user_id)
        .execute(store.pool())
        .await
        .unwrap();
    let auth = AuthContext {
        user_id,
        tenant_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
        tenant_slug: "legacy".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    };
    let request = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "metrics-smoke".to_owned(),
            workflow_yaml: WORKFLOW.to_owned(),
        },
        target: factory_core::model::RunTarget::Url(repo.to_str().unwrap().to_owned()),
        base_commit_sha: CommitSha::parse(&git(repo, &["rev-parse", "HEAD"]).await).unwrap(),
        prompt: "noop".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: Vec::new(),
        mcp_server_ids: Vec::new(),
    };
    store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse(key).unwrap(),
            &request,
            Utc::now(),
        )
        .await
        .unwrap();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn standalone_worker_metrics_stay_off_the_public_server(pool: PgPool) {
    let mut database_url = url::Url::parse(&std::env::var("DATABASE_URL").unwrap()).unwrap();
    database_url.set_path(pool.connect_options().get_database().unwrap());
    let database_url = database_url.as_str();

    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]).await;
    git(
        repo.path(),
        &["commit", "-q", "--allow-empty", "-m", "base"],
    )
    .await;

    let store = PgStore::new(pool);
    // One task held by a dead worker whose lease has run out, one waiting.
    create_run(&store, repo.path(), "abandoned").await;
    let dead = WorkerId::parse("dead-worker").unwrap();
    store
        .claim_next_task(&dead, Duration::from_secs(60), Utc::now())
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE workflow_tasks SET lease_expires_at = now() WHERE status = 'running'")
        .execute(store.pool())
        .await
        .unwrap();
    create_run(&store, repo.path(), "waiting").await;

    let mut server = Factory::spawn(
        &[
            "serve",
            "--skip-migrations",
            "--bind=127.0.0.1:0",
            "--metrics-bind=127.0.0.1:0",
        ],
        database_url,
    );
    let server_metrics = server.metrics_address().await;
    let public = server
        .logged(
            "starting factory control-plane HTTP API & Web UI server",
            "bind",
        )
        .await;
    await_samples(
        &server_metrics,
        &["factory_queue_depth 1", "factory_leases_active 0"],
    )
    .await;

    // `true` stands in for bubblewrap: the sandboxed command "succeeds".
    let mut worker = Factory::spawn(
        &[
            "worker",
            "--skip-migrations",
            "--worker-metrics-bind=127.0.0.1:0",
            "--bwrap-bin=/usr/bin/true",
            "--unsafe-disable-sandbox-limits",
        ],
        database_url,
    );
    let worker_metrics = worker.metrics_address().await;
    await_samples(
        &worker_metrics,
        &[
            "factory_worker_tasks_total{outcome=\"succeeded\"} 2",
            "factory_leases_reclaimed_total{action=\"requeued\"} 1",
            "factory_worker_sweep_failures_total 0",
        ],
    )
    .await;

    let public_metrics = reqwest::get(format!("http://{public}/metrics"))
        .await
        .unwrap();
    assert_eq!(public_metrics.status(), reqwest::StatusCode::NOT_FOUND);

    worker.terminate().await;
    server.terminate().await;
}

#[tokio::test]
async fn taken_metrics_port_stops_worker_startup() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap();
    // The database is never reached: nothing listens on port 1.
    let mut worker = Factory::spawn(
        &[
            "worker",
            &format!("--worker-metrics-bind={address}"),
            "--unsafe-disable-sandbox-limits",
            "--unsafe-disable-sandbox-hardening",
        ],
        "postgres://nobody@127.0.0.1:1/none",
    );
    let mut log = String::new();
    let status = tokio::time::timeout(DEADLINE, async {
        while let Some(line) = worker.log.next_line().await.unwrap() {
            log.push_str(&line);
            log.push('\n');
        }
        worker.child.wait().await.unwrap()
    })
    .await
    .expect("worker kept running without its metrics listener");
    assert!(!status.success());
    assert!(
        log.contains(&format!("failed to bind metrics listener {address}")),
        "{log}"
    );
}
