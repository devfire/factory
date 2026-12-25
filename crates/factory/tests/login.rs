//! Runs the real `factory` binary through the device login flow.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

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
            "access_token": "session-token",
            "token_type": "Bearer",
            "expires_in": 43200
        })))
        .expect(1)
        .mount(&api)
        .await;

    let credentials = tempfile::tempdir().unwrap();
    // A shared directory the user picked must keep its mode.
    std::fs::set_permissions(credentials.path(), PermissionsExt::from_mode(0o755)).unwrap();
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
    let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(credentials.path()), 0o755);
    assert_eq!(mode(credentials_file.as_path()), 0o600);
    api.verify().await;
}

#[tokio::test]
async fn unreadable_credentials_are_not_reported_as_logged_out() {
    // A directory at the file's path fails to read even when run as root.
    let unreadable = tempfile::tempdir().unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_factory"))
        .arg("whoami")
        .env_clear()
        .env("FACTORY_CREDENTIALS_FILE", unreadable.path())
        .output()
        .await
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("failed to read stored CLI credentials"));
    assert!(!stderr.contains("factory login"), "{stderr}");
}

#[tokio::test]
async fn local_login_reads_the_password_from_stdin() {
    use tokio::io::AsyncWriteExt;

    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/local/token"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "username": "ci",
            "password": "correct horse battery"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "session-token",
            "token_type": "Bearer",
            "expires_in": 43200
        })))
        .expect(1)
        .mount(&api)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let credentials_file = dir.path().join("credentials");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_factory"))
        .args(["login", "--local", "--username", "ci"])
        .env_clear()
        .env("FACTORY_API_URL", api.uri())
        .env("FACTORY_CREDENTIALS_FILE", &credentials_file)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"correct horse battery\r\n").await.unwrap();
    drop(stdin);
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "Logged in.\n");
    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credentials_file).unwrap()).unwrap();
    assert_eq!(
        stored.get(api.uri()).and_then(serde_json::Value::as_str),
        Some("session-token")
    );
    api.verify().await;
}
