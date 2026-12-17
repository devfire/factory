//! End-to-end: real `omp` binary -> `CredentialProxy` -> mock Anthropic
//! upstream. Ignored by default (requires an `omp` binary on the host);
//! run with `cargo test -p factory-harness --test proxy_omp_e2e -- --ignored`.

use factory_harness::proxy::{
    CredentialProxy, GrantLimits, Provider, ProviderConfig, render_models_yml,
};
use factory_core::model::CostUsd;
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

    let proxy = CredentialProxy::start(
        vec![ProviderConfig {
            provider: Provider::Anthropic,
            upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
            api_key: SecretString::from(REAL_KEY),
        }],
        "127.0.0.1:0".parse().expect("bind addr"),
    )
    .await
    .expect("proxy starts");
    let guard = proxy
        .mint(
            vec![Provider::Anthropic],
            Some("claude-sonnet-4-5".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(120),
            "e2e/run".to_owned(),
        )
        .expect("mint token");

    let agent_dir = tempfile::tempdir().expect("agent dir");
    std::fs::write(
        agent_dir.path().join("models.yml"),
        render_models_yml(&proxy.base_url(), guard.token(), &[Provider::Anthropic]),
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
    assert!(stdout.contains("PROXY_OK"), "unexpected omp stdout: {stdout}");
    assert!(!stdout.contains(REAL_KEY));
    drop(guard);
}
