//! End-to-end through the real bubblewrap sandbox: `BubblewrapRunner` ->
//! sandboxed `omp` -> `CredentialProxy` -> mock Anthropic upstream, plus a
//! network-enabled `Command` state receiving no credential material.
//! Ignored by default (requires `bwrap` and an `omp` binary on the host);
//! run with `cargo test -p factory-harness --test proxy_bwrap_e2e -- --ignored`.

use factory_core::ids::{CommitSha, ExternalExecutionId, RunId, TaskId};
use factory_core::model::{CostUsd, HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode};
use factory_core::ports::HarnessRunner;
use factory_harness::proxy::{EgressHost, Provider, ProviderConfig};
use factory_harness::{BubblewrapConfig, BubblewrapRunner};
use secrecy::SecretString;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const REAL_KEY: &str = "sk-ant-real-canary-key-0000000002";

const ANTHROPIC_SSE: &str = "\
event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-5\",\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\
\n\
event: content_block_start\n\
data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\
\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"SANDBOX_PROXY_OK\"}}\n\
\n\
event: content_block_stop\n\
data: {\"type\":\"content_block_stop\",\"index\":0}\n\
\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\
\n\
event: message_stop\n\
data: {\"type\":\"message_stop\"}\n";

fn git(repo: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "factory-test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "factory-test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .unwrap_or_else(|e| panic!("git command: {e}"));
    assert!(output.status.success(), "git {args:?} failed");
}

fn head_commit(repo: &Path) -> CommitSha {
    let output = std::process::Command::new("git")
        .current_dir(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap_or_else(|e| panic!("git command: {e}"));
    CommitSha::parse(String::from_utf8_lossy(&output.stdout).trim())
        .unwrap_or_else(|e| panic!("commit id: {e:?}"))
}

fn make_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("repo dir: {e}"));
    git(dir.path(), &["init", "--quiet"]);
    std::fs::write(dir.path().join("README.md"), "fixture\n")
        .unwrap_or_else(|e| panic!("write fixture: {e}"));
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "--quiet", "-m", "fixture"]);
    dir
}

/// Whether any process on the host has `needle` in its command line.
fn on_a_command_line(needle: &str) -> bool {
    std::fs::read_dir("/proc")
        .unwrap_or_else(|e| panic!("read /proc: {e}"))
        .filter_map(|entry| std::fs::read(entry.ok()?.path().join("cmdline")).ok())
        .any(|cmdline| String::from_utf8_lossy(&cmdline).contains(needle))
}

fn user_journal() -> String {
    let output = std::process::Command::new("journalctl")
        .args(["--user", "--since=-10min", "--output=export"])
        .output()
        .unwrap_or_else(|e| panic!("journalctl: {e}"));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn test_output_limit() -> factory_core::model::OutputByteLimit {
    factory_core::model::OutputByteLimit::try_new(4 * 1024 * 1024)
        .unwrap_or_else(|| panic!("4 MiB is a valid output limit"))
}

fn request(repo: &Path, command: HarnessCommand, network: NetworkAccess) -> HarnessRequest {
    HarnessRequest {
        llm_credentials: Vec::new(),
        mcp_servers: Vec::new(),
        skills: Vec::new(),
        run_id: RunId::new(),
        task_id: TaskId::new(),
        tenant_id: uuid::Uuid::nil(),
        external_id: ExternalExecutionId::parse("e2e-exec")
            .unwrap_or_else(|e| panic!("external id: {e:?}")),
        repo_url: repo.to_string_lossy().into_owned(),
        repository: None,
        requested_by: "alice".to_owned(),
        work_origin: None,
        base_commit: head_commit(repo),
        input_commit: head_commit(repo),
        input_ref: None,
        workspace_mode: WorkspaceMode::ReadOnly,
        network_access: network,
        command,
        input_files: Vec::new(),
        expected_output_artifacts: Vec::new(),
        publish_revision_ref: None,
        change_request: None,
    }
}

#[tokio::test]
#[ignore = "requires bwrap and omp binary on the host"]
// Cohesive end-to-end sandbox scenario; splitting it would fragment the single fixture flow.
#[allow(clippy::too_many_lines)]
async fn sandboxed_omp_uses_proxy_and_command_state_gets_no_credentials() {
    // Unique per run, so that an earlier run's journal cannot match.
    let prompt = format!("say hi {}", RunId::new());
    let prompt_in_argv = Arc::new(AtomicBool::new(false));
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header("x-api-key", REAL_KEY))
        .respond_with({
            // `omp` is running while it waits for this response.
            let (prompt, prompt_in_argv) = (prompt.clone(), Arc::clone(&prompt_in_argv));
            move |_: &Request| {
                prompt_in_argv.store(on_a_command_line(&prompt), Ordering::SeqCst);
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(ANTHROPIC_SSE)
            }
        })
        .expect(1)
        .mount(&upstream)
        .await;

    // Egress target for the CONNECT checks below: the mock upstream's own
    // loopback address, allowlisted — and still refused by the proxy's
    // non-public-address gate, so no tunnel to it may ever open.
    let upstream_port = Url::parse(&upstream.uri())
        .expect("wiremock uri")
        .port()
        .expect("wiremock port");

    let omp_bin = std::env::var("OMP_BIN").unwrap_or_else(|_| {
        let home = std::env::var("HOME").expect("HOME");
        format!("{home}/.local/bin/omp")
    });
    let config = BubblewrapConfig {
        omp_bin: omp_bin.into(),
        bridge_bin: std::path::PathBuf::from(env!("CARGO_BIN_EXE_factory-netbridge")),
        egress_allowlist: vec![
            EgressHost::parse(&format!("127.0.0.1:{upstream_port}")).expect("egress entry"),
        ],
        proxy_providers: Some(vec![ProviderConfig {
            provider: Provider::Anthropic,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
            bedrock: None,
        }]),
        ..BubblewrapConfig::default()
    };
    let runner = BubblewrapRunner::new(config);
    let repo = make_repo();
    let deadline = Instant::now() + Duration::from_secs(180);

    let outcome = runner
        .execute(
            request(
                repo.path(),
                HarnessCommand::OmpYolo {
                    prompt: prompt.clone(),
                    model: "anthropic/claude-sonnet-4-5".to_owned(),
                    llm_provider_ref: None,
                    mcp_servers: Vec::new(),
                    skills: None,
                    max_cost_usd: CostUsd::from_usd_whole(5),
                    max_time: Duration::from_secs(120),
                    output_schema: None,
                    max_output_bytes: test_output_limit(),
                },
                NetworkAccess::Enabled,
            ),
            deadline,
            CancellationToken::new(),
            factory_core::model::OutputSink::discard(),
            factory_core::trace::TraceSink::discard(),
        )
        .await
        .expect("sandboxed omp execution");
    assert_eq!(outcome.exit_code, 0, "stderr: {}", outcome.stderr);
    assert!(
        outcome.stdout.contains("SANDBOX_PROXY_OK"),
        "stdout: {}",
        outcome.stdout
    );
    assert!(!outcome.stdout.contains(REAL_KEY));
    assert!(!outcome.stderr.contains(REAL_KEY));

    // The prompt reaches the model, but neither `ps` nor the host journal.
    let requests = upstream.received_requests().await.unwrap_or_default();
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(&prompt))
    );
    assert!(!prompt_in_argv.load(Ordering::SeqCst), "prompt in argv");
    let journal = user_journal();
    assert!(journal.contains("factory-sandbox-"), "scope not in journal");
    assert!(!journal.contains(&prompt), "prompt in the host journal");

    // A network-enabled Command state must see no credential material.
    let outcome = runner
        .execute(
            request(
                repo.path(),
                HarnessCommand::Command {
                    argv: vec!["env".to_owned()],
                    env: std::collections::BTreeMap::new(),
                    max_output_bytes: test_output_limit(),
                },
                NetworkAccess::Enabled,
            ),
            deadline,
            CancellationToken::new(),
            factory_core::model::OutputSink::discard(),
            factory_core::trace::TraceSink::discard(),
        )
        .await
        .expect("command execution");
    assert_eq!(outcome.exit_code, 0, "stderr: {}", outcome.stderr);
    for needle in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "factory-proxy.",
        REAL_KEY,
    ] {
        assert!(
            !outcome.stdout.contains(needle),
            "command state leaked {needle}: {}",
            outcome.stdout
        );
    }
    // The only network path offered to the sandbox is the bridged proxy port.
    assert!(
        outcome.stdout.contains("HTTPS_PROXY=http://127.0.0.1:"),
        "expected proxy env: {}",
        outcome.stdout
    );
    // `models.yml` base URLs point at that same port, so loopback must
    // bypass the proxy env (both cases) or clients self-CONNECT to it.
    for needle in [
        "NO_PROXY=127.0.0.1,localhost",
        "no_proxy=127.0.0.1,localhost",
    ] {
        assert!(
            outcome.stdout.contains(needle),
            "expected {needle}: {}",
            outcome.stdout
        );
    }

    // Even allowlisted loopback egress is refused: the CONNECT target
    // resolves to a non-public address, so the proxy opens no tunnel back
    // to host services (SSRF / DNS-rebinding gate).
    let outcome = runner
        .execute(
            request(
                repo.path(),
                HarnessCommand::Command {
                    argv: vec![
                        "curl".to_owned(),
                        "-sS".to_owned(),
                        "--noproxy".to_owned(),
                        String::new(),
                        "--proxytunnel".to_owned(),
                        "-x".to_owned(),
                        "http://127.0.0.1:43117".to_owned(),
                        format!("http://127.0.0.1:{upstream_port}/egress-check"),
                    ],
                    env: std::collections::BTreeMap::new(),
                    max_output_bytes: test_output_limit(),
                },
                NetworkAccess::Enabled,
            ),
            deadline,
            CancellationToken::new(),
            factory_core::model::OutputSink::discard(),
            factory_core::trace::TraceSink::discard(),
        )
        .await
        .expect("loopback egress execution");
    assert_ne!(
        outcome.exit_code, 0,
        "loopback egress unexpectedly succeeded: {}",
        outcome.stdout
    );

    // Non-allowlisted egress is refused (via proxy CONNECT denial), and a
    // direct connection bypassing the proxy is impossible (severed netns).
    for argv in [
        vec!["curl", "-sS", "-m", "8", "https://example.com"],
        vec![
            "curl",
            "-sS",
            "-m",
            "8",
            "--noproxy",
            "*",
            "https://1.1.1.1",
        ],
    ] {
        let outcome = runner
            .execute(
                request(
                    repo.path(),
                    HarnessCommand::Command {
                        argv: argv.iter().map(ToString::to_string).collect(),
                        env: std::collections::BTreeMap::new(),
                        max_output_bytes: test_output_limit(),
                    },
                    NetworkAccess::Enabled,
                ),
                deadline,
                CancellationToken::new(),
                factory_core::model::OutputSink::discard(),
                factory_core::trace::TraceSink::discard(),
            )
            .await
            .expect("denied egress execution");
        assert_ne!(
            outcome.exit_code, 0,
            "egress {argv:?} unexpectedly succeeded: {}",
            outcome.stdout
        );
    }
}

#[tokio::test]
#[ignore = "requires bwrap on the host"]
async fn orphans_are_reaped_by_the_sandbox_init_not_the_bridge() {
    // The subshell exits at once and orphans its `sleep`. A zombie would
    // keep its `/proc` entry.
    const SCRIPT: &str = r#"
        echo "bridge=$PPID $(cat /proc/$PPID/comm) init=$(cat /proc/1/comm)"
        orphan=$(sleep 0.1 >/dev/null & echo $!)
        for _ in $(seq 100); do
            [ -e "/proc/$orphan" ] || { echo reaped; break; }
            sleep 0.05
        done
    "#;
    let runner = BubblewrapRunner::new(BubblewrapConfig {
        bridge_bin: env!("CARGO_BIN_EXE_factory-netbridge").into(),
        // Without a provider or an egress host there is no proxy to bridge to.
        egress_allowlist: vec![EgressHost::parse("example.com:443").expect("egress entry")],
        proxy_providers: Some(Vec::new()),
        ..BubblewrapConfig::default()
    });
    let repo = make_repo();
    let outcome = runner
        .execute(
            request(
                repo.path(),
                HarnessCommand::Command {
                    argv: ["sh", "-c", SCRIPT].map(str::to_owned).to_vec(),
                    env: std::collections::BTreeMap::new(),
                    max_output_bytes: test_output_limit(),
                },
                NetworkAccess::Enabled,
            ),
            Instant::now() + Duration::from_secs(60),
            CancellationToken::new(),
            factory_core::model::OutputSink::discard(),
            factory_core::trace::TraceSink::discard(),
        )
        .await
        .expect("command execution");
    assert_eq!(outcome.exit_code, 0, "stderr: {}", outcome.stderr);
    // `comm` is cut to 15 characters.
    assert_eq!(
        outcome.stdout,
        "bridge=2 factory-netbrid init=bwrap\nreaped\n"
    );
}

#[tokio::test]
#[ignore = "requires bwrap on the host"]
async fn command_output_is_delivered_while_the_step_runs() {
    let runner = BubblewrapRunner::new(BubblewrapConfig {
        bridge_bin: std::path::PathBuf::from(env!("CARGO_BIN_EXE_factory-netbridge")),
        ..BubblewrapConfig::default()
    });
    let repo = make_repo();
    let (sink, mut live) = factory_core::model::OutputSink::channel(64);
    let command = HarnessCommand::Command {
        argv: ["sh", "-c", "echo started; sleep 3; echo finished >&2"]
            .map(str::to_owned)
            .to_vec(),
        env: std::collections::BTreeMap::new(),
        max_output_bytes: test_output_limit(),
    };
    let execution = runner.execute(
        request(repo.path(), command, NetworkAccess::Disabled),
        Instant::now() + Duration::from_secs(60),
        CancellationToken::new(),
        sink,
        factory_core::trace::TraceSink::discard(),
    );
    tokio::pin!(execution);

    let first = tokio::select! {
        chunk = live.recv() => chunk.expect("live output"),
        _ = &mut execution => panic!("the step ended before any live output"),
    };
    assert_eq!(first.content, "started\n");

    let outcome = execution.await.expect("command execution");
    assert_eq!(outcome.exit_code, 0, "stderr: {}", outcome.stderr);
    let last = live.recv().await.expect("trailing output");
    assert_eq!(last.stream, factory_core::model::ProcessStream::Stderr);
    assert_eq!(last.content, "finished\n");
}
