//! Unversioned probes and the published API description.

use reqwest::Method;

use crate::client::{ClientError, FactoryClient, MAX_JSON_RESPONSE_BYTES};
use crate::dto::HealthResponse;

impl FactoryClient {
    /// Liveness probe via `GET /healthz`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn healthz(&self) -> Result<HealthResponse, ClientError> {
        self.get_json("healthz").await
    }

    /// Readiness probe via `GET /readyz`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when not ready (`503`) or on decode failure.
    pub async fn readyz(&self) -> Result<HealthResponse, ClientError> {
        self.get_json("readyz").await
    }

    /// The server's `OpenAPI` document as JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn openapi_json(&self) -> Result<serde_json::Value, ClientError> {
        self.get_json("openapi.json").await
    }

    /// The server's `OpenAPI` document as YAML.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or transport failure.
    pub async fn openapi_yaml(&self) -> Result<String, ClientError> {
        let url = self.join_url("openapi.yaml")?;
        let response = self
            .execute_with_retry(Method::GET, &url, None, None::<&()>)
            .await?;
        let bytes = factory_egress::read_body_capped(response, MAX_JSON_RESPONSE_BYTES)
            .await
            .map_err(|e| crate::client::map_body_error(MAX_JSON_RESPONSE_BYTES, e))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}
