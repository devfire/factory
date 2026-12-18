//! Device-flow bootstrap, identity, and tenant-switch client methods.

use reqwest::Method;
use serde::Deserialize;

use crate::client::{ClientError, FactoryClient, MAX_JSON_RESPONSE_BYTES, read_bounded_bytes};

/// Response of `POST /auth/device/code`.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceCodeResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: i64,
    pub interval: i64,
}

/// One poll of `POST /auth/device/token`, decoded without treating device
/// errors as transport failures.
#[derive(Debug, Clone, PartialEq)]
pub enum DeviceTokenOutcome {
    Authorized { access_token: String },
    Pending,
    SlowDown { interval_secs: i64 },
    Expired,
    Consumed,
    InvalidGrant,
}

impl FactoryClient {
    /// Requests a device+user code pair via `POST /auth/device/code`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`]/[`ClientError::Transport`] and friends as
    /// for [`Self::create_run`].
    pub async fn device_code(&self) -> Result<DeviceCodeResponse, ClientError> {
        self.request_json(
            Method::POST,
            "auth/device/code",
            None,
            Some(&serde_json::json!({})),
        )
        .await
    }

    /// Polls `POST /auth/device/token` once. Non-success device errors are
    /// mapped onto [`DeviceTokenOutcome`] instead of [`ClientError`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] only for transport/URL/decode failures.
    pub async fn device_token_poll(
        &self,
        device_code: &str,
    ) -> Result<DeviceTokenOutcome, ClientError> {
        let url = self
            .base_url
            .join("auth/device/token")
            .map_err(|e| ClientError::InvalidUrl(e.to_string()))?;
        let resp = self
            .http
            .post(url)
            .timeout(self.policy.per_attempt_timeout)
            .json(&serde_json::json!({ "device_code": device_code }))
            .send()
            .await?;
        let status = resp.status();
        let bytes = read_bounded_bytes(resp, MAX_JSON_RESPONSE_BYTES).await?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        if status.is_success() {
            let token = value
                .get("access_token")
                .and_then(serde_json::Value::as_str)
                .ok_or(ClientError::InvalidUrl(
                    "device token response missing access_token".to_owned(),
                ))?;
            return Ok(DeviceTokenOutcome::Authorized {
                access_token: token.to_owned(),
            });
        }
        Ok(
            match value.get("error").and_then(serde_json::Value::as_str) {
                Some("authorization_pending") => DeviceTokenOutcome::Pending,
                Some("slow_down") => DeviceTokenOutcome::SlowDown {
                    interval_secs: value
                        .get("interval")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(5)
                        .max(1),
                },
                Some("expired_token") => DeviceTokenOutcome::Expired,
                Some("consumed") => DeviceTokenOutcome::Consumed,
                _ => DeviceTokenOutcome::InvalidGrant,
            },
        )
    }

    /// Fetches `GET /v1/me` for the Bearer session.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn me(&self) -> Result<crate::handlers::identity::MeResponse, ClientError> {
        self.request_json(Method::GET, "v1/me", None, None::<&serde_json::Value>)
            .await
    }

    /// Revokes the Bearer session via `POST /auth/logout`.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn logout(&self) -> Result<(), ClientError> {
        self.request_empty(
            Method::POST,
            "auth/logout",
            None,
            None::<&serde_json::Value>,
        )
        .await
    }

    /// Rotates the Bearer session onto another tenant via
    /// `POST /auth/tenant/switch`; returns the new raw token.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn switch_tenant(&self, slug: &str) -> Result<String, ClientError> {
        let value: serde_json::Value = self
            .request_json(
                Method::POST,
                "auth/tenant/switch",
                None,
                Some(&serde_json::json!({ "slug": slug })),
            )
            .await?;
        value
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                ClientError::InvalidUrl("tenant switch response missing access_token".to_owned())
            })
    }
}
