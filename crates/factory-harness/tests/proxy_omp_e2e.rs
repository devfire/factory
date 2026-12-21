//! End-to-end: real `omp` binary -> `factory-netbridge` (loopback, as in
//! the sandbox) -> per-task Unix socket -> `CredentialProxy` -> mock
//! Anthropic upstream. Ignored by default (requires an `omp` binary on
//! the host); run with
//! `cargo test -p factory-harness --test proxy_omp_e2e -- --ignored`.

use factory_core::model::CostUsd;
use factory_harness::proxy::{
    CredentialProxy, GrantLimits, Provider, ProviderConfig, render_models_yml,
};
use secrecy::SecretString;
use std::time::Duration;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REAL_KEY: &str = "sk-ant-real-canary-key-0000000001";

const ANTHROPIC_SSE: &str = "\
event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-5\",\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\
\n\
event: content_block_start\n\
data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\
\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"PROXY_OK\"}}\n\
\n\
event: content_block_stop\n\
data: {\"type\":\"content_block_stop\",\"index\":0}\n\
\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\
\n\
event: message_stop\n\
data: {\"type\":\"message_stop\"}\n";

#[tokio::test]
#[ignore = "requires omp binary (set OMP_BIN or have `omp` on PATH)"]
#[allow(clippy::too_many_lines)]
async fn omp_completes_through_credential_proxy() {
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

    let config = ProviderConfig {
        provider: Provider::Anthropic,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("claude-sonnet-4-5".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(120),
            "e2e/run".to_owned(),
        )
        .expect("mint token");

    // No TCP listener on the proxy: serve the grant on a per-task Unix
    // socket and bridge it to a loopback port with the same
    // `factory-netbridge` the sandbox uses, so `omp` sees the same
    // `http://127.0.0.1:<port>` base URL as in production.
    let socket_dir = tempfile::tempdir().expect("socket dir");
    let socket_path = socket_dir.path().join("proxy.sock");
    guard.serve_task_socket(&socket_path).expect("serve socket");
    let bridge_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
        probe.local_addr().expect("probe addr").port()
    };
    let proxy_base = format!("http://127.0.0.1:{bridge_port}");
    let mut bridge = std::process::Command::new(env!("CARGO_BIN_EXE_factory-netbridge"))
        .arg("--socket")
        .arg(&socket_path)
        .arg("--port")
        .arg(bridge_port.to_string())
        .arg("--")
        .args(["sleep", "120"])
        .spawn()
        .expect("spawn netbridge");
    // Wait until the bridge accepts (it binds before spawning `sleep`).
    for _ in 0..50 {
        if std::net::TcpStream::connect(format!("127.0.0.1:{bridge_port}")).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let agent_dir = tempfile::tempdir().expect("agent dir");
    std::fs::write(
        agent_dir.path().join("models.yml"),
        render_models_yml(&proxy_base, guard.token(), &[Provider::Anthropic]),
    )
    .expect("write models.yml");
    // The sandbox-facing models.yml must never contain the real key.
    let yml = std::fs::read_to_string(agent_dir.path().join("models.yml")).expect("read yml");
    assert!(!yml.contains(REAL_KEY));

    let omp_bin = std::env::var("OMP_BIN").unwrap_or_else(|_| "omp".to_owned());
    let work = tempfile::tempdir().expect("work dir");
    let output = tokio::process::Command::new(&omp_bin)
        .args([
            "-p",
            "--mode=json",
            "--no-session",
            "--no-tools",
            "--model=anthropic/claude-sonnet-4-5",
            "--",
            "say hi",
        ])
        .current_dir(work.path())
        .env("PI_CODING_AGENT_DIR", agent_dir.path())
        // Same proxy env as the sandbox: provider calls to the loopback
        // bridge port must bypass `HTTP(S)_PROXY` (which points at that
        // very port) via `NO_PROXY`, or clients self-CONNECT to it.
        .env("HTTP_PROXY", &proxy_base)
        .env("HTTPS_PROXY", &proxy_base)
        .env("http_proxy", &proxy_base)
        .env("https_proxy", &proxy_base)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_BASE_URL")
        .output()
        .await
        .expect("run omp");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "omp failed: status={} stdout={stdout} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("PROXY_OK"),
        "unexpected omp stdout: {stdout}"
    );
    assert!(!stdout.contains(REAL_KEY));
    let kill_result = bridge.kill();
    drop(kill_result);
    let wait_result = bridge.wait();
    drop(wait_result);
    drop(guard);
}
