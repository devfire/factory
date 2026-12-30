//! Device-flow bootstrap, identity, and tenant-switch client methods.

use reqwest::{Method, StatusCode};
use secrecy::SecretString;
use serde::Serialize;
use tokio::time::Instant;
use url::Url;

use crate::client::{
    ClientError, FactoryClient, MAX_JSON_RESPONSE_BYTES, redacted_url, summarize_body,
};
use crate::dto::{
    DeviceCodeResponse as DeviceCodeWire, DeviceErrorCode, DeviceErrorResponse, DeviceTokenRequest,
    DeviceTokenResponse, TenantListResponse, TenantSwitchRequest, TenantSwitchResponse,
};
use crate::error::ProblemDetails;

#[derive(Serialize)]
struct EmptyBody {}

/// Response of `POST /auth/device/code`. `device_code` is a
/// [`SecretString`]: its `Debug` output is redacted.
#[derive(Debug, Clone)]
pub struct DeviceCodeResponse {
    pub device_code: SecretString,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: i64,
    pub interval: i64,
}

/// One poll of `POST /auth/device/token`, decoded without treating device
/// errors as transport failures. `access_token` is a [`SecretString`]:
/// its `Debug` output is redacted.
#[derive(Debug, Clone)]
pub enum DeviceTokenOutcome {
    Authorized {
        access_token: SecretString,
    },
    Pending,
    SlowDown {
        interval_secs: i64,
    },
    Expired,
    Consumed,
    InvalidGrant,
    /// Permanent refusal: the approver lost access. Stop polling.
    Denied,
    /// The server or a proxy failed temporarily (RFC 8628
    /// `temporarily_unavailable`/`server_error`, a 502/503/504 page, or a
    /// connect/timeout error). Keep polling with a longer interval.
    Temporary,
}

impl FactoryClient {
    /// Requests a device+user code pair via `POST /auth/device/code`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::DeviceFlow`] for an RFC 8628 error body (for
    /// example `slow_down` when rate limited), and otherwise as
    /// [`Self::create_run`]. Never retried.
    pub async fn device_code(&self) -> Result<DeviceCodeResponse, ClientError> {
        let url = self.join_url("auth/device/code")?;
        let (status, bytes) = self.post_device(&url, &EmptyBody {}).await?;
        if !status.is_success() {
            return Err(device_failure(status, &url, &bytes));
        }
        let wire: DeviceCodeWire = serde_json::from_slice(&bytes)?;
        Ok(DeviceCodeResponse {
            device_code: SecretString::from(wire.device_code),
            user_code: wire.user_code,
            verification_uri: wire.verification_uri,
            expires_in: wire.expires_in,
            interval: wire.interval,
        })
    }

    /// Polls `POST /auth/device/token` once. The polling states of RFC 8628
    /// are mapped onto [`DeviceTokenOutcome`] instead of [`ClientError`];
    /// temporary failures (RFC 8628 `temporarily_unavailable`/`server_error`,
    /// non-JSON proxy 502/503/504 pages, connect/timeout errors) surface as
    /// [`DeviceTokenOutcome::Temporary`]. The entire send + body read is
    /// bounded by `policy.overall_deadline`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on transport, URL, timeout/deadline, unexpected
    /// HTTP error, or malformed success-body failures.
    pub async fn device_token_poll(
        &self,
        device_code: &str,
    ) -> Result<DeviceTokenOutcome, ClientError> {
        let url = self.join_url("auth/device/token")?;
        let request = DeviceTokenRequest {
            device_code: device_code.to_owned(),
        };
        let (status, bytes) = match self.post_device(&url, &request).await {
            Ok(pair) => pair,
            Err(ClientError::Transport(err)) if err.is_connect() || err.is_timeout() => {
                return Ok(DeviceTokenOutcome::Temporary);
            }
            Err(error) => return Err(error),
        };
        if status.is_success() {
            let ok: DeviceTokenResponse = serde_json::from_slice(&bytes)?;
            return Ok(DeviceTokenOutcome::Authorized {
                access_token: SecretString::from(ok.access_token),
            });
        }
        if let Ok(err) = serde_json::from_slice::<DeviceErrorResponse>(&bytes) {
            match err.error {
                DeviceErrorCode::AuthorizationPending => return Ok(DeviceTokenOutcome::Pending),
                DeviceErrorCode::SlowDown => {
                    return Ok(DeviceTokenOutcome::SlowDown {
                        interval_secs: err.interval.unwrap_or(5).max(1),
                    });
                }
                DeviceErrorCode::ExpiredToken => return Ok(DeviceTokenOutcome::Expired),
                DeviceErrorCode::Consumed => return Ok(DeviceTokenOutcome::Consumed),
                DeviceErrorCode::InvalidGrant => return Ok(DeviceTokenOutcome::InvalidGrant),
                DeviceErrorCode::AccessDenied => return Ok(DeviceTokenOutcome::Denied),
                DeviceErrorCode::ServerError | DeviceErrorCode::TemporarilyUnavailable => {
                    return Ok(DeviceTokenOutcome::Temporary);
                }
                DeviceErrorCode::InvalidRequest => {}
            }
        }
        if matches!(
            status,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        ) {
            return Ok(DeviceTokenOutcome::Temporary);
        }
        Err(device_failure(status, &url, &bytes))
    }

    /// One unauthenticated device-flow POST, returning the status and body of
    /// any response: these endpoints do not answer with problem details.
    async fn post_device<Req: Serialize + Sync>(
        &self,
        url: &Url,
        body: &Req,
    ) -> Result<(StatusCode, Vec<u8>), ClientError> {
        if self.policy.overall_deadline.is_zero() {
            return Err(ClientError::DeadlineExceeded);
        }
        let deadline = Instant::now() + self.policy.overall_deadline;
        tokio::time::timeout_at(deadline, async {
            let resp = self
                .http
                .post(url.clone())
                .timeout(self.policy.per_attempt_timeout)
                .json(body)
                .send()
                .await
                .map_err(|err| {
                    if err.is_timeout() && Instant::now() >= deadline {
                        ClientError::DeadlineExceeded
                    } else {
                        ClientError::Transport(err)
                    }
                })?;
            let status = resp.status();
            let bytes = factory_egress::read_body_capped(resp, MAX_JSON_RESPONSE_BYTES)
                .await
                .map_err(|e| crate::client::map_body_error(MAX_JSON_RESPONSE_BYTES, e))?;
            Ok((status, bytes))
        })
        .await
        .map_err(|_| ClientError::DeadlineExceeded)?
    }

    /// Fetches `GET /v1/me` for the Bearer session.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn me(&self) -> Result<crate::dto::MeResponse, ClientError> {
        self.get_json("v1/me").await
    }

    /// Revokes the Bearer session via `POST /v1/auth/logout`.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn logout(&self) -> Result<(), ClientError> {
        self.request_empty::<()>(Method::POST, "v1/auth/logout", None, None)
            .await
    }

    /// Lists the tenants the Bearer session's user belongs to, via
    /// `GET /v1/auth/tenants`.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn list_tenants(&self) -> Result<TenantListResponse, ClientError> {
        self.get_json("v1/auth/tenants").await
    }

    /// Rotates the Bearer session onto another tenant via
    /// `POST /v1/auth/tenant/switch`; returns the new raw token.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn switch_tenant(&self, slug: &str) -> Result<SecretString, ClientError> {
        let request = TenantSwitchRequest {
            slug: slug.to_owned(),
        };
        let resp: TenantSwitchResponse = self
            .post_json("v1/auth/tenant/switch", None, &request)
            .await?;
        Ok(SecretString::from(resp.access_token))
    }
}

/// Error for a failed device-flow request.
fn device_failure(status: StatusCode, url: &Url, bytes: &[u8]) -> ClientError {
    let method = Method::POST.as_str().to_owned();
    let url = redacted_url(url);
    if let Ok(error) = serde_json::from_slice::<DeviceErrorResponse>(bytes) {
        return ClientError::DeviceFlow {
            status,
            method,
            url,
            error: error.error,
        };
    }
    match serde_json::from_slice::<ProblemDetails>(bytes) {
        Ok(problem) => ClientError::Api {
            status,
            method,
            url,
            problem: Box::new(problem),
        },
        Err(_) => ClientError::UnexpectedStatus {
            status,
            method,
            url,
            body: summarize_body(bytes),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use chrono::Utc;
    use factory_core::model::MAX_ARTIFACT_BYTES;
    use secrecy::SecretString;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::client::{ClientError, ClientRetryPolicy, FactoryClient};
    use crate::client_auth::DeviceTokenOutcome;

    #[tokio::test]
    async fn device_token_poll_surfaces_non_json_proxy_error_as_temporary() {
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/device/token"))
            .respond_with(
                ResponseTemplate::new(502)
                    .set_body_string("<html><body>502 Bad Gateway</body></html>"),
            )
            .expect(1)
            .mount(&mock)
            .await;

        let client = FactoryClient::anonymous(&mock.uri()).unwrap();
        assert!(matches!(
            client.device_token_poll("dev-code").await.unwrap(),
            DeviceTokenOutcome::Temporary
        ));
    }

    #[tokio::test]
    async fn device_token_poll_enforces_overall_deadline() {
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/device/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(300))
                    .set_body_json(serde_json::json!({ "access_token": "tok" })),
            )
            .mount(&mock)
            .await;

        let client = FactoryClient::with_policy(
            &mock.uri(),
            SecretString::from("unused"),
            ClientRetryPolicy {
                max_attempts: 1,
                initial_interval: Duration::from_millis(10),
                max_interval: Duration::from_millis(50),
                connect_timeout: Duration::from_secs(2),
                per_attempt_timeout: Duration::from_secs(10),
                overall_deadline: Duration::from_millis(50),
            },
        )
        .unwrap();

        let err = client.device_token_poll("dev-code").await.unwrap_err();
        assert!(
            matches!(err, ClientError::DeadlineExceeded),
            "expected DeadlineExceeded, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn device_token_poll_maps_temporarily_unavailable_as_temporary() {
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/device/token"))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_body_json(serde_json::json!({ "error": "temporarily_unavailable" })),
            )
            .expect(1)
            .mount(&mock)
            .await;

        let client = FactoryClient::anonymous(&mock.uri()).unwrap();
        assert!(matches!(
            client.device_token_poll("dev-code").await.unwrap(),
            DeviceTokenOutcome::Temporary
        ));
    }

    #[tokio::test]
    async fn device_token_poll_maps_rfc8628_device_errors() {
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/device/token"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({ "error": "authorization_pending" })),
            )
            .expect(1)
            .mount(&mock)
            .await;

        let client = FactoryClient::anonymous(&mock.uri()).unwrap();
        assert!(matches!(
            client.device_token_poll("dev-code").await.unwrap(),
            DeviceTokenOutcome::Pending
        ));
    }

    #[tokio::test]
    async fn get_plan_accepts_max_artifact_size_inside_json_envelope() {
        let mock = MockServer::start().await;
        let run_id = Uuid::new_v4();
        let max_plan_body = "x".repeat(MAX_ARTIFACT_BYTES);
        let payload = crate::dto::PlanResponse {
            approval: Some(crate::dto::ApprovalResponse {
                id: Uuid::new_v4(),
                run_id,
                task_id: Uuid::new_v4(),
                binding: crate::dto::ApprovalBindingResponse {
                    plan_artifact_id: Uuid::new_v4(),
                    plan_sha256: "a".repeat(64),
                    base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                    workflow_sha256: "b".repeat(64),
                },
                prompt: "Approve plan?".to_owned(),
                status: crate::dto::ApprovalStatusDto::Pending,
                reviewer: None,
                feedback: None,
                created_at: Utc::now(),
                expires_at: Utc::now(),
                resolved_at: None,
            }),
            sha256: "a".repeat(64),
            content_type: "text/markdown".to_owned(),
            body_utf8: max_plan_body,
            workflow_sha256: "b".repeat(64),
            workflow_revision: Some(3),
            workflow_yaml: "version: \"1\"\n".to_owned(),
            effective_commands: Vec::new(),
        };
        Mock::given(method("GET"))
            .and(path(format!("/v1/runs/{run_id}/plan")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&payload))
            .expect(1)
            .mount(&mock)
            .await;

        let client = FactoryClient::new(&mock.uri(), SecretString::from("test-token")).unwrap();
        let plan = client.get_plan(run_id).await.unwrap();
        assert_eq!(plan.body_utf8.len(), MAX_ARTIFACT_BYTES);
    }
}
