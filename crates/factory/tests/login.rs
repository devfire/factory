//! Runs the real `factory` binary through the device login flow.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn container_login_prints_public_browser_url() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "device-code",
            "user_code": "ABCD2345",
            "verification_uri": "/auth/device",
            "expires_in": 60,
            "interval": 0
        })))
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/device/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "session-token"
        })))
        .expect(1)
        .mount(&api)
        .await;

    let credentials = tempfile::tempdir().unwrap();
    let credentials_file = credentials.path().join("credentials");
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_factory"))
        .arg("login")
        .env_clear()
        .env("FACTORY_API_URL", api.uri())
        .env("FACTORY_PUBLIC_BASE_URL", "http://127.0.0.1:8080")
        .env("FACTORY_CREDENTIALS_FILE", &credentials_file)
        .output()
        .await
        .unwrap();

    assert!(
        output.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        concat!(
            "Open this URL in your browser to approve:\n",
            "  http://127.0.0.1:8080/auth/device\n",
            "Enter this user code:              ABCD2345\n",
            "Logged in.\n"
        )
    );
    assert!(credentials_file.is_file());
    api.verify().await;
}
