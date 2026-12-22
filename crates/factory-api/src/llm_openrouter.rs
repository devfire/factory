//! `OpenRouter` PKCE enrollment (issue #52 Phase 1), mirroring `Flower`'s
//! `openrouter.rs` flow server-side: authorize at `openrouter.ai/auth`
//! with an S256 challenge + state + key label, then exchange the one-time
//! code at `/api/v1/auth/keys` for a Factory-scoped derived key. The
//! minted key is returned only to be HPKE-sealed by the caller; it is
//! never stored, returned by any API, or logged.

use std::time::Duration;

use async_trait::async_trait;
use factory_core::llm_provider::{
    LlmLoginError, LlmProviderEnrollment, LlmProviderKind, MintedCredential,
};
use serde::Deserialize;
use url::Url;

use crate::client::read_bounded_bytes;

const AUTH_URL: &str = "https://openrouter.ai/auth";
const KEYS_URL: &str = "https://openrouter.ai/api/v1/auth/keys";
const KEY_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OAUTH_RESPONSE_BYTES: usize = 1024 * 1024;

/// `OpenRouter` implementation of [`LlmProviderEnrollment`].
pub struct OpenRouterEnrollment {
    client: reqwest::Client,
    // Test-only endpoint override (wiremock); never set in production.
    keys_url: String,
}

impl std::fmt::Debug for OpenRouterEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenRouterEnrollment")
            .field("keys_url", &self.keys_url)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct KeysResponse {
    key: Option<String>,
    #[serde(default)]
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(serde::Serialize)]
struct KeysRequest<'a> {
    code: &'a str,
    code_verifier: &'a str,
    code_challenge_method: &'a str,
}

impl OpenRouterEnrollment {
    /// Builds with a 15-second-timeout HTTP client (Flower's exchange budget).
    ///
    /// Redirects are disabled so a 307/308 cannot forward the POST body
    /// (`code`/`code_verifier`) to another host.
    ///
    /// # Errors
    ///
    /// Returns [`LlmLoginError::ExchangeFailed`] if the HTTP client
    /// cannot be built.
    pub fn new() -> Result<Self, LlmLoginError> {
        let client = reqwest::Client::builder()
            .timeout(KEY_EXCHANGE_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("factory")
            .build()
            .map_err(|_| LlmLoginError::ExchangeFailed {
                reason: "failed to build HTTP client".to_owned(),
            })?;
        Ok(Self {
            client,
            keys_url: KEYS_URL.to_owned(),
        })
    }

    /// Test-only constructor pointed at a mock upstream.
    ///
    /// # Errors
    ///
    /// Same as [`Self::new`].
    pub fn with_keys_url(keys_url: String) -> Result<Self, LlmLoginError> {
        let mut enrollment = Self::new()?;
        enrollment.keys_url = keys_url;
        Ok(enrollment)
    }
}

#[async_trait]
impl LlmProviderEnrollment for OpenRouterEnrollment {
    fn kind(&self) -> LlmProviderKind {
        LlmProviderKind::openrouter()
    }

    fn supports_interactive_login(&self) -> bool {
        true
    }

    fn authorize_url(
        &self,
        callback_url: &Url,
        state: &str,
        pkce_challenge: &str,
        key_label: &str,
    ) -> Option<Url> {
        let mut url = Url::parse(AUTH_URL).ok()?;
        url.query_pairs_mut()
            .append_pair("callback_url", callback_url.as_str())
            .append_pair("code_challenge", pkce_challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state)
            .append_pair("key_label", key_label);
        Some(url)
    }

    async fn exchange(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<MintedCredential, LlmLoginError> {
        let response = self
            .client
            .post(&self.keys_url)
            .json(&KeysRequest {
                code,
                code_verifier: verifier,
                code_challenge_method: "S256",
            })
            .send()
            .await
            .map_err(|e| LlmLoginError::ExchangeFailed {
                reason: format!(
                    "provider unreachable ({})",
                    e.status()
                        .map_or_else(|| "transport".to_owned(), |s| s.to_string())
                ),
            })?;
        if !response.status().is_success() {
            return Err(LlmLoginError::ExchangeFailed {
                reason: format!("provider returned {}", response.status()),
            });
        }
        let bytes = read_bounded_bytes(response, MAX_OAUTH_RESPONSE_BYTES)
            .await
            .map_err(|_| LlmLoginError::InvalidResponse {
                reason: "response was not the expected keys payload".to_owned(),
            })?;
        let body: KeysResponse =
            serde_json::from_slice(&bytes).map_err(|_| LlmLoginError::InvalidResponse {
                reason: "response was not the expected keys payload".to_owned(),
            })?;
        let key = body.key.filter(|k| !k.trim().is_empty()).ok_or_else(|| {
            LlmLoginError::InvalidResponse {
                reason: "response contained no key".to_owned(),
            }
        })?;
        Ok(MintedCredential::new(key, body.expires_at, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorize_url_carries_pkce_state_and_label() {
        let enrollment = OpenRouterEnrollment::new().expect("build enrollment");
        let callback =
            Url::parse("http://127.0.0.1:8080/auth/llm/openrouter/callback").expect("cb");
        let url = enrollment
            .authorize_url(&callback, "state-1", "challenge-1", "factory")
            .expect("url");
        let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(pairs.get("state").map(String::as_str), Some("state-1"));
        assert_eq!(pairs.get("key_label").map(String::as_str), Some("factory"));
        assert!(
            pairs
                .get("callback_url")
                .is_some_and(|c| c.contains("/auth/llm/openrouter/callback"))
        );
    }
}
