//! Device-flow bootstrap, identity, and tenant-switch client methods.

use reqwest::Method;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::client::{ClientError, FactoryClient, MAX_JSON_RESPONSE_BYTES, read_bounded_bytes};

#[derive(Deserialize)]
struct AccessTokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct DeviceTokenErrorResponse {
    error: Option<String>,
    interval: Option<i64>,
}

#[derive(Serialize)]
struct EmptyBody {}

#[derive(Serialize)]
struct DeviceTokenRequest<'a> {
    device_code: &'a str,
}

#[derive(Serialize)]
struct TenantSwitchRequest<'a> {
    slug: &'a str,
}

#[derive(Deserialize)]
struct DeviceCodeWire {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: i64,
    interval: i64,
}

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
    Authorized { access_token: SecretString },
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
        let wire: DeviceCodeWire = self
            .post_json("auth/device/code", None, &EmptyBody {})
            .await?;
        Ok(DeviceCodeResponse {
            device_code: SecretString::from(wire.device_code),
            user_code: wire.user_code,
            verification_uri: wire.verification_uri,
            expires_in: wire.expires_in,
            interval: wire.interval,
        })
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
        let url = self.join_url("auth/device/token")?;
        let resp = self
            .http
            .post(url)
            .timeout(self.policy.per_attempt_timeout)
            .json(&DeviceTokenRequest { device_code })
            .send()
            .await?;
        let status = resp.status();
        let bytes = read_bounded_bytes(resp, MAX_JSON_RESPONSE_BYTES).await?;
        if status.is_success() {
            let ok: AccessTokenResponse = serde_json::from_slice(&bytes)?;
            return Ok(DeviceTokenOutcome::Authorized {
                access_token: SecretString::from(ok.access_token),
            });
        }
        let err: DeviceTokenErrorResponse = serde_json::from_slice(&bytes)?;
        Ok(match err.error.as_deref() {
            Some("authorization_pending") => DeviceTokenOutcome::Pending,
            Some("slow_down") => DeviceTokenOutcome::SlowDown {
                interval_secs: err.interval.unwrap_or(5).max(1),
            },
            Some("expired_token") => DeviceTokenOutcome::Expired,
            Some("consumed") => DeviceTokenOutcome::Consumed,
            _ => DeviceTokenOutcome::InvalidGrant,
        })
    }

    /// Fetches `GET /v1/me` for the Bearer session.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn me(&self) -> Result<crate::dto::MeResponse, ClientError> {
        self.get_json("v1/me").await
    }

    /// Revokes the Bearer session via `POST /auth/logout`.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn logout(&self) -> Result<(), ClientError> {
        self.request_empty::<()>(Method::POST, "auth/logout", None, None)
            .await
    }

    /// Rotates the Bearer session onto another tenant via
    /// `POST /auth/tenant/switch`; returns the new raw token.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn switch_tenant(&self, slug: &str) -> Result<SecretString, ClientError> {
        let resp: AccessTokenResponse = self
            .post_json("auth/tenant/switch", None, &TenantSwitchRequest { slug })
            .await?;
        Ok(SecretString::from(resp.access_token))
    }
}
