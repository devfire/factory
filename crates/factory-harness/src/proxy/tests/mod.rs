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
mod unit;

pub(super) const REAL_KEY: &str = "sk-real-canary-key-1234567890";

async fn start_proxy(upstream: &MockServer) -> (CredentialProxy, TokenGuard) {
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
    };
    let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("proxy starts");
    let guard = proxy
        .mint(
            vec![Provider::OpenAi],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    (proxy, guard)
}

fn chat_body(model: &str) -> String {
    serde_json::json!({ "model": model, "messages": [] }).to_string()
}
