//! `logs download` paging against a mock control plane (#494).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::process::Output;

use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// `factory args…` with a stored session token and `api` as the server.
async fn factory(api: &MockServer, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().join("credentials");
    std::fs::write(
        &credentials,
        json!({ api.uri(): "session-token" }).to_string(),
    )
    .unwrap();
    tokio::process::Command::new(env!("CARGO_BIN_EXE_factory"))
        .args(args)
        .env_clear()
        .env("FACTORY_API_URL", api.uri())
        .env("FACTORY_CREDENTIALS_FILE", &credentials)
        .output()
        .await
        .unwrap()
}

const RUN_ID: &str = "00000000-0000-0000-0000-000000000001";
const TASK_ID: &str = "00000000-0000-0000-0000-000000000002";
const LOG_ID: &str = "log1";

fn log_path() -> String {
    format!("/v1/runs/{RUN_ID}/tasks/{TASK_ID}/logs/{LOG_ID}")
}

/// Two pages: `one-` at offset 0 (more follow, next offset 4) and `two!`
/// at offset 4 (last page).
async fn mount_two_pages(api: &MockServer) {
    Mock::given(method("GET"))
        .and(path(log_path()))
        .and(query_param("offset", "0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes("one-".as_bytes())
                .insert_header("x-has-more", "true")
                .insert_header("x-next-offset", "4"),
        )
        .mount(api)
        .await;
    Mock::given(method("GET"))
        .and(path(log_path()))
        .and(query_param("offset", "4"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes("two!".as_bytes())
                .insert_header("x-has-more", "false")
                .insert_header("x-next-offset", "8"),
        )
        .mount(api)
        .await;
}

fn download_args<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["logs", "download", RUN_ID, TASK_ID, LOG_ID, "--offset", "0"];
    args.extend_from_slice(extra);
    args
}

#[tokio::test]
async fn download_without_limit_fetches_all_pages() {
    let api = MockServer::start().await;
    mount_two_pages(&api).await;
    let out = factory(&api, &download_args(&[])).await;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"one-two!");
    assert_eq!(api.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn download_with_limit_reports_next_offset_and_stops() {
    let api = MockServer::start().await;
    mount_two_pages(&api).await;
    let out = factory(&api, &download_args(&["--limit", "4"])).await;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"one-");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--offset 4"),
        "stderr should give the next offset, got: {stderr}"
    );
    assert_eq!(api.received_requests().await.unwrap().len(), 1);
}
