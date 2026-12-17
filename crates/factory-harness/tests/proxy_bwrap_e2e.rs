//! End-to-end through the real bubblewrap sandbox: `BubblewrapRunner` ->
//! sandboxed `omp` -> `CredentialProxy` -> mock Anthropic upstream, plus a
//! network-enabled `Command` state receiving no credential material.
//! Ignored by default (requires `bwrap` and an `omp` binary on the host);
//! run with `cargo test -p factory-harness --test proxy_bwrap_e2e -- --ignored`.

use factory_core::ids::{ExternalExecutionId, RunId, TaskId};
use factory_core::model::{
    CostUsd, HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode,
};
use factory_core::ports::HarnessRunner;
use factory_harness::proxy::{Provider, ProviderConfig};
use factory_harness::{BubblewrapConfig, BubblewrapRunner};
use secrecy::SecretString;
use std::path::Path;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
        .expect("git command");
    assert!(output.status.success(), "git {args:?} failed");
}

fn make_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("repo dir");
    git(dir.path(), &["init", "--quiet"]);
    std::fs::write(dir.path().join("README.md"), "fixture\n").expect("write fixture");
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "--quiet", "-m", "fixture"]);
    dir
}

fn request(repo: &Path, command: HarnessCommand, network: NetworkAccess) -> HarnessRequest {
    HarnessRequest {
        run_id: RunId::new(),
        task_id: TaskId::new(),
        external_id: ExternalExecutionId::parse("e2e-exec").expect("external id"),
        repo_url: repo.to_string_lossy().into_owned(),
        input_commit_or_ref: "HEAD".to_owned(),
        workspace_mode: WorkspaceMode::ReadOnly,
        network_access: network,
        command,
        input_files: Vec::new(),
        expected_output_artifacts: Vec::new(),
        publish_revision_ref: None,
    }
}

#[tokio::test]
#[ignore = "requires bwrap and omp binary on the host"]
async fn sandboxed_omp_uses_proxy_and_command_state_gets_no_credentials() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header("x-api-key", REAL_KEY))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(ANTHROPIC_SSE),
        )
        .expect(1)
        .mount(&upstream)
        .await;

    let omp_bin = std::env::var("OMP_BIN").unwrap_or_else(|_| {
        let home = std::env::var("HOME").expect("HOME");
        format!("{home}/.local/bin/omp")
    });
    let config = BubblewrapConfig {
        omp_bin: omp_bin.into(),
        proxy_providers: Some(vec![ProviderConfig {
            provider: Provider::Anthropic,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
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
                    prompt: "say hi".to_owned(),
                    model: Some("anthropic/claude-sonnet-4-5".to_owned()),
                    max_cost_usd: CostUsd::from_usd_whole(5),
                    max_time: Duration::from_secs(120),
                    output_schema: None,
                },
                NetworkAccess::Enabled,
            ),
            deadline,
            CancellationToken::new(),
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

    // A network-enabled Command state must see no credential material.
    let outcome = runner
        .execute(
            request(
                repo.path(),
                HarnessCommand::Command {
                    argv: vec!["env".to_owned()],
                },
                NetworkAccess::Enabled,
            ),
            deadline,
            CancellationToken::new(),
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
}
