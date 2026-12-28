use super::*;
use axum::http::{Method, StatusCode};
use secrecy::SecretString;
use std::time::Duration;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod cost;
mod http;
mod limits;
mod mcp;
mod streaming;
mod unit;

pub(super) const REAL_KEY: &str = "sk-real-canary-key-1234567890";

fn start_proxy(upstream: &MockServer) -> (CredentialProxy, TokenGuard, TaskSocket) {
    start_provider_proxy(upstream, Provider::OpenAi)
}

fn start_provider_proxy(
    upstream: &MockServer,
    provider: Provider,
) -> (CredentialProxy, TokenGuard, TaskSocket) {
    let config = ProviderConfig {
        provider,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    (proxy, guard, socket)
}

/// Per-task Unix socket a guard is served on (keeps the temp dir alive).
pub(super) struct TaskSocket {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl TaskSocket {
    pub(super) fn path(&self) -> &std::path::Path {
        &self.path
    }
}

pub(super) fn serve_task_socket(guard: &mut TokenGuard) -> TaskSocket {
    let dir = tempfile::tempdir().expect("socket dir");
    let path = dir.path().join("proxy.sock");
    guard.serve_task_socket(&path).expect("serve socket");
    TaskSocket { _dir: dir, path }
}

/// Sends one raw HTTP request over the task socket; returns the raw
/// response (empty on I/O error, e.g. the guard was dropped mid-flight).
pub(super) async fn raw_request(socket: &std::path::Path, raw: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let Ok(mut stream) = tokio::net::UnixStream::connect(socket).await else {
        return String::new();
    };
    if stream.write_all(raw.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut out = Vec::new();
    // I/O errors (e.g. guard dropped mid-flight) yield whatever arrived.
    stream.read_to_end(&mut out).await.unwrap_or_default();
    String::from_utf8_lossy(&out).into_owned()
}

/// Builds and sends one provider-route request over the task socket.
pub(super) async fn socket_request(
    socket: &std::path::Path,
    method: &str,
    path: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, String) {
    use std::fmt::Write as _;
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nhost: proxy\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        // Writing to a `String` is infallible.
        let write_result = write!(raw, "{name}: {value}\r\n");
        debug_assert!(write_result.is_ok(), "writing to a String cannot fail");
    }
    raw.push_str("\r\n");
    raw.push_str(body);
    let text = raw_request(socket, &raw).await;
    (status_of(&text), text)
}

pub(super) fn status_of(raw: &str) -> StatusCode {
    raw.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY)
}

fn chat_body(model: &str) -> String {
    serde_json::json!({ "model": model, "messages": [] }).to_string()
}
