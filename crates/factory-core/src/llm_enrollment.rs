//! Enrollment vs. materialization seams for LLM providers (issue #52):
//! how a tenant connection is established (interactive PKCE-style or
//! federation config) is separate from turning a stored row into usable
//! credential material at grant-mint time — folding them breaks Bedrock.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::llm_crypto::{LlmCryptoError, SecretEncryption};
use crate::llm_provider::LlmProviderConnection;

/// Extensible provider kind (`openrouter`, `bedrock`, …). Stored as TEXT;
/// validated to the same shape the `0012` CHECK enforces.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LlmProviderKind(String);

impl LlmProviderKind {
    pub const OPENROUTER: &'static str = "openrouter";
    pub const BEDROCK: &'static str = "bedrock";

    /// # Errors
    /// Returns [`LlmLoginError::InvalidKind`] unless `raw` is 1–64 chars of
    /// `[a-z0-9_-]` starting alphanumeric.
    pub fn parse(raw: &str) -> Result<Self, LlmLoginError> {
        let valid = !raw.is_empty()
            && raw.len() <= 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && raw
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(LlmLoginError::InvalidKind(raw.to_owned()))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn openrouter() -> Self {
        Self(Self::OPENROUTER.to_owned())
    }

    #[must_use]
    pub fn bedrock() -> Self {
        Self(Self::BEDROCK.to_owned())
    }
}

impl std::fmt::Display for LlmProviderKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors from provider login/enrollment. Messages are operator-safe: no
/// secret material, no raw provider response bodies.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LlmLoginError {
    #[error("unknown LLM provider kind `{0}`")]
    InvalidKind(String),
    #[error("provider login exchange failed: {reason}")]
    ExchangeFailed { reason: String },
    #[error("provider login response was invalid: {reason}")]
    InvalidResponse { reason: String },
}

/// A credential minted by a provider login exchange: short-lived in memory
/// only — sealed to HPKE ciphertext before persistence, never logged.
#[derive(Clone)]
pub struct MintedCredential {
    secret: SecretString,
    pub provider_expires_at: Option<DateTime<Utc>>,
    pub account_label: Option<String>,
}

impl MintedCredential {
    #[must_use]
    pub fn new(
        secret: impl Into<String>,
        provider_expires_at: Option<DateTime<Utc>>,
        account_label: Option<String>,
    ) -> Self {
        Self {
            secret: SecretString::from(secret.into()),
            provider_expires_at,
            account_label,
        }
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.secret.expose_secret()
    }

    /// Consumes the credential and hands the plaintext to the sealer; the
    /// `SecretString` wrapper zeroizes its buffer on drop.
    #[must_use]
    pub fn into_expose(self) -> SecretString {
        self.secret
    }

    /// Seals the minted secret under `sealer` with row-bound `aad`,
    /// consuming (and zeroizing) the plaintext wrapper.
    ///
    /// # Errors
    /// Returns [`LlmCryptoError`] if HPKE sealing fails.
    pub fn into_sealed(
        self,
        sealer: &SecretEncryption,
        aad: &[u8],
    ) -> Result<Vec<u8>, LlmCryptoError> {
        sealer.seal(self.secret.expose_secret().as_bytes(), aad)
    }
}

impl std::fmt::Debug for MintedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedCredential")
            .field("secret", &"[REDACTED]")
            .field("provider_expires_at", &self.provider_expires_at)
            .field("account_label", &self.account_label)
            .finish()
    }
}

/// How a tenant connection is established (locked seam, issue #52):
/// interactive PKCE-style vs non-interactive federation. Worker-side
/// materialization is the separate [`CredentialSource`] seam (Phase 2/3) —
/// never fold the two together, or Bedrock-style federation breaks.
#[async_trait]
pub trait LlmProviderEnrollment: Send + Sync + 'static {
    fn kind(&self) -> LlmProviderKind;
    /// Interactive flows return the provider authorize URL; federation
    /// flows return `None` and enroll by persisting non-secret config.
    fn authorize_url(
        &self,
        callback_url: &Url,
        state: &str,
        pkce_challenge: &str,
        key_label: &str,
    ) -> Option<Url>;
    /// Exchanges a one-time provider code (+ PKCE verifier) for the minted
    /// credential. The plaintext is returned only to be sealed immediately.
    async fn exchange(&self, code: &str, verifier: &str)
    -> Result<MintedCredential, LlmLoginError>;

    /// # Errors
    /// Returns [`LlmLoginError::InvalidResponse`] when non-secret enrollment
    /// config is malformed for this kind.
    fn validate_config(&self, _config: &Value) -> Result<(), LlmLoginError> {
        Ok(())
    }
}

/// Kind → enrollment lookup used by the `/auth/llm/{kind}/…` routes.
/// Unknown kinds resolve to `None` (404) without enumerating deployments.
#[derive(Clone, Default)]
pub struct LlmEnrollmentRegistry {
    by_kind: HashMap<String, Arc<dyn LlmProviderEnrollment>>,
}

impl std::fmt::Debug for LlmEnrollmentRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmEnrollmentRegistry")
            .field("kinds", &self.by_kind.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl LlmEnrollmentRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn register(mut self, enrollment: Arc<dyn LlmProviderEnrollment>) -> Self {
        self.by_kind
            .insert(enrollment.kind().as_str().to_owned(), enrollment);
        self
    }

    #[must_use]
    pub fn get(&self, kind: &str) -> Option<Arc<dyn LlmProviderEnrollment>> {
        self.by_kind.get(kind).cloned()
    }
}

/// Credential material resolved for one task grant (Phase 2 seam). The
/// secret joins only that task's redaction set and is zeroized with it.
#[derive(Clone)]
pub struct ResolvedCredential {
    pub secret: SecretString,
    pub expires_at: Option<DateTime<Utc>>,
    /// Federated material (Bedrock-class, Phase 3): short-lived
    /// `AssumeRole` credentials SigV4-signing the upstream request.
    /// `secret` is empty for federated resolutions.
    pub federated: Option<crate::llm_bedrock::FederatedCredential>,
}

impl std::fmt::Debug for ResolvedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedCredential")
            .field("secret", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("federated", &"[REDACTED]")
            .finish()
    }
}

/// Errors resolving stored/federated material into a task credential.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialResolveError {
    #[error("stored credential could not be decrypted: {0}")]
    Decrypt(#[from] LlmCryptoError),
    #[error("credential materialization failed: {reason}")]
    Failed { reason: String },
}

/// Worker-side: turn a stored connection row into usable credential
/// material for one task grant. Implemented per kind; called at
/// grant-mint time only (no caching — Phase 2).
#[async_trait]
pub trait CredentialSource: Send + Sync + 'static {
    async fn resolve(
        &self,
        conn: &LlmProviderConnection,
    ) -> Result<ResolvedCredential, CredentialResolveError>;
}

/// [`CredentialSource`] for stored-secret connections (OpenRouter-class):
/// HPKE-opens the row's ciphertext under its row-bound AAD with the
/// worker's decryption ring. Federation connections (no ciphertext) are
/// Phase 3 and fail closed here.
pub struct StoredSecretCredentialSource {
    ring: std::sync::Arc<crate::llm_crypto::SecretDecryptionRing>,
}

impl StoredSecretCredentialSource {
    #[must_use]
    pub fn new(ring: std::sync::Arc<crate::llm_crypto::SecretDecryptionRing>) -> Self {
        Self { ring }
    }
}

#[async_trait]
impl CredentialSource for StoredSecretCredentialSource {
    async fn resolve(
        &self,
        conn: &LlmProviderConnection,
    ) -> Result<ResolvedCredential, CredentialResolveError> {
        let (Some(ciphertext), Some(key_id)) = (&conn.secret_encrypted, &conn.key_id) else {
            return Err(CredentialResolveError::Failed {
                reason: format!(
                    "connection {} has no stored secret (federation materialization is Phase 3)",
                    conn.id
                ),
            });
        };
        let aad = crate::llm_crypto::canonical_aad(
            conn.tenant_id,
            conn.id,
            conn.kind.as_str(),
            key_id,
        );
        let opened = self.ring.open(key_id, ciphertext, &aad)?;
        let secret = String::from_utf8(opened.expose_secret().to_vec()).map_err(|_| {
            CredentialResolveError::Failed {
                reason: format!("decrypted credential for connection {} is not UTF-8", conn.id),
            }
        })?;
        Ok(ResolvedCredential {
            secret: SecretString::from(secret),
            expires_at: conn.provider_expires_at,
            federated: None,
        })
    }
}
