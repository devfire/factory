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

use zeroize::Zeroizing;

use crate::llm_crypto::{LlmCryptoError, SecretEncryption};
use crate::llm_provider::LlmProviderConnection;

/// Extensible provider kind (`openrouter`, `bedrock`, …). Stored as TEXT;
/// validated to the same shape the `0012` CHECK enforces. Deserialization
/// goes through [`LlmProviderKind::parse`] (`try_from`), so invalid
/// strings (empty, uppercase, NUL, `../`, >64 bytes) cannot bypass
/// validation via serde.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LlmProviderKind(String);

impl TryFrom<String> for LlmProviderKind {
    type Error = LlmLoginError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<LlmProviderKind> for String {
    fn from(kind: LlmProviderKind) -> Self {
        kind.0
    }
}

impl LlmProviderKind {
    pub const OPENROUTER: &'static str = "openrouter";
    pub const BEDROCK: &'static str = "bedrock";
    pub const MAX_LEN: usize = 64;
    /// The shape [`Self::parse`] accepts, as a regular expression.
    pub const PATTERN: &'static str = "^[a-z0-9][a-z0-9_-]{0,63}$";

    /// # Errors
    /// Returns [`LlmLoginError::InvalidKind`] unless `raw` is 1–64 chars of
    /// `[a-z0-9_-]` starting alphanumeric.
    pub fn parse(raw: &str) -> Result<Self, LlmLoginError> {
        let valid = !raw.is_empty()
            && raw.len() <= Self::MAX_LEN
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
    /// Whether this kind establishes connections via interactive browser
    /// login (`authorize_url` returns `Some`). Federation kinds keep the
    /// `false` default and enroll by config via the API instead. Listing
    /// code (UI) uses this to decide whether to offer a connect button;
    /// the connect route itself stays authoritative via `authorize_url`.
    fn supports_interactive_login(&self) -> bool {
        false
    }
    /// Exchanges a one-time provider code (+ PKCE verifier) for the minted
    /// credential. The plaintext is returned only to be sealed immediately.
    async fn exchange(&self, code: &str, verifier: &str)
    -> Result<MintedCredential, LlmLoginError>;

    /// # Errors
    /// Returns [`LlmLoginError::InvalidResponse`] when non-secret enrollment
    /// config is malformed for this kind. Fails closed by default: kinds
    /// that accept federation config (e.g. Bedrock) must override this.
    fn validate_config(&self, _config: &Value) -> Result<(), LlmLoginError> {
        Err(LlmLoginError::InvalidResponse {
            reason: format!(
                "provider kind `{}` does not accept config_json updates",
                self.kind()
            ),
        })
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

    /// All registered enrollments sorted by kind. The sort pins a
    /// deterministic order (map iteration order is unspecified) for
    /// listings and tests.
    #[must_use]
    pub fn enrollments(&self) -> Vec<Arc<dyn LlmProviderEnrollment>> {
        let mut all: Vec<Arc<dyn LlmProviderEnrollment>> = self.by_kind.values().cloned().collect();
        all.sort_by(|a, b| a.kind().as_str().cmp(b.kind().as_str()));
        all
    }
}

/// Resolved credential material for a single task grant: either a bearer/API
/// key or short-lived federated AWS credentials. Making the two variants
/// mutually exclusive in the type system eliminates illegal "both set" or
/// "empty secret alongside federated" states.
#[derive(Clone)]
pub enum CredentialMaterial {
    /// Stored bearer/API key decrypted for this grant.
    ApiKey(SecretString),
    /// Short-lived `sts:AssumeRole` credentials for SigV4-signed Bedrock calls.
    Federated(crate::llm_bedrock::FederatedCredential),
}

impl std::fmt::Debug for CredentialMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiKey(_) => f.debug_tuple("ApiKey").field(&"[REDACTED]").finish(),
            Self::Federated(_) => f.debug_tuple("Federated").field(&"[REDACTED]").finish(),
        }
    }
}

/// Credential material resolved for one task grant (Phase 2 seam). The
/// secret joins only that task's redaction set and is zeroized with it.
#[derive(Clone)]
pub struct ResolvedCredential {
    pub material: CredentialMaterial,
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for ResolvedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedCredential")
            .field("material", &self.material)
            .field("expires_at", &self.expires_at)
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
    #[error("credential materialization failed transiently (retryable): {reason}")]
    Transient { reason: String },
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
        let aad =
            crate::llm_crypto::canonical_aad(conn.tenant_id, conn.id, conn.kind.as_str(), key_id);
        let opened = self.ring.open(key_id, ciphertext, &aad)?;
        // Convert to `String` via a `Zeroizing` buffer so no unzeroized
        // copy of the decrypted credential survives on the heap.
        let mut bytes = Zeroizing::new(opened.expose_secret().to_vec());
        let secret = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|_| {
            CredentialResolveError::Failed {
                reason: format!(
                    "decrypted credential for connection {} is not UTF-8",
                    conn.id
                ),
            }
        })?;
        Ok(ResolvedCredential {
            material: CredentialMaterial::ApiKey(SecretString::from(secret)),
            expires_at: conn.provider_expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeEnrollment {
        kind: LlmProviderKind,
        interactive: bool,
    }

    #[async_trait]
    impl LlmProviderEnrollment for FakeEnrollment {
        fn kind(&self) -> LlmProviderKind {
            self.kind.clone()
        }

        fn authorize_url(
            &self,
            _callback_url: &Url,
            _state: &str,
            _pkce_challenge: &str,
            _key_label: &str,
        ) -> Option<Url> {
            None
        }

        fn supports_interactive_login(&self) -> bool {
            self.interactive
        }

        async fn exchange(
            &self,
            _code: &str,
            _verifier: &str,
        ) -> Result<MintedCredential, LlmLoginError> {
            Err(LlmLoginError::ExchangeFailed {
                reason: "fake".to_owned(),
            })
        }
    }

    fn fake(kind: &str, interactive: bool) -> Arc<FakeEnrollment> {
        Arc::new(FakeEnrollment {
            kind: LlmProviderKind::parse(kind).unwrap(),
            interactive,
        })
    }

    #[test]
    fn enrollments_sorted_by_kind_with_interactive_flags() {
        let registry = LlmEnrollmentRegistry::new()
            .register(fake("openrouter", true))
            .register(fake("bedrock", false));
        let listed: Vec<(String, bool)> = registry
            .enrollments()
            .iter()
            .map(|e| (e.kind().as_str().to_owned(), e.supports_interactive_login()))
            .collect();
        assert_eq!(
            listed,
            vec![
                ("bedrock".to_owned(), false),
                ("openrouter".to_owned(), true),
            ]
        );
    }

    #[test]
    fn enrollments_empty_registry_is_empty() {
        assert!(LlmEnrollmentRegistry::new().enrollments().is_empty());
    }

    #[test]
    fn kind_deserialization_validates() {
        let valid: LlmProviderKind =
            serde_json::from_str("\"openrouter\"").expect("valid kind should deserialize");
        assert_eq!(valid, LlmProviderKind::openrouter());
        assert_eq!(
            serde_json::to_string(&valid).expect("kind should serialize"),
            "\"openrouter\""
        );
        for invalid in [
            "\"\"",
            "\"OpenRouter\"",
            "\"a\\u0000b\"",
            "\"../etc\"",
            "\"-leading\"",
        ] {
            assert!(
                serde_json::from_str::<LlmProviderKind>(invalid).is_err(),
                "invalid kind {invalid} must be rejected"
            );
        }
        let too_long = format!("\"{}\"", "a".repeat(65));
        assert!(serde_json::from_str::<LlmProviderKind>(&too_long).is_err());
    }

    #[test]
    fn validate_config_fails_closed_by_default() {
        let enrollment = fake("openrouter", true);
        assert!(
            enrollment
                .validate_config(&serde_json::json!({"arbitrary": true}))
                .is_err()
        );
    }

    #[test]
    fn credential_material_debug_redacts_secrets() {
        let api_key = ResolvedCredential {
            material: CredentialMaterial::ApiKey(SecretString::from("sk-super-secret-value")),
            expires_at: None,
        };
        let api_debug = format!("{api_key:?}");
        assert!(!api_debug.contains("sk-super-secret-value"), "{api_debug}");
        assert!(api_debug.contains("[REDACTED]"), "{api_debug}");

        let fed = ResolvedCredential {
            material: CredentialMaterial::Federated(crate::llm_bedrock::FederatedCredential {
                access_key_id: "ASIATESTKEYID".to_owned(),
                secret_access_key: SecretString::from("aws-secret-access-key"),
                session_token: Some(SecretString::from("aws-session-token")),
                region: crate::llm_bedrock::AwsRegion::parse("us-east-1").unwrap(),
                expires_at: Utc::now(),
            }),
            expires_at: None,
        };
        let fed_debug = format!("{fed:?}");
        assert!(!fed_debug.contains("aws-secret-access-key"), "{fed_debug}");
        assert!(!fed_debug.contains("aws-session-token"), "{fed_debug}");
        assert!(fed_debug.contains("[REDACTED]"), "{fed_debug}");
    }
}
