//! Bedrock federation types + `SigV4` signing (issue #52 Phase 3).
//!
//! Enrollment stores only non-secret config (`role_arn`, `region`,
//! Factory-generated `external_id`) in `config_json` — zero long-lived
//! secret in Postgres. At grant-mint time the worker calls
//! `sts:AssumeRole` with the deployment's own AWS identity plus that
//! `external_id`, yielding a 1-hour credential that materializes
//! into the task's grant (never cached, never persisted). The proxy
//! then presents it to Bedrock Runtime's OpenAI-compatible endpoint,
//! SigV4-signed per request.
//!
//! The HTTP leg of `AssumeRole` lives with the harness-side
//! `CredentialSource` impl (provider HTTP clients stay out of core,
//! mirroring `OpenRouterEnrollment` in factory-api); this module is
//! pure types, validation, and signing.

mod sigv4;
#[cfg(test)]
mod tests;

pub use self::sigv4::{hmac_sha256, sigv4_sign_headers};

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::llm_enrollment::{LlmLoginError, LlmProviderEnrollment, LlmProviderKind};

fn invalid(reason: impl Into<String>) -> LlmLoginError {
    LlmLoginError::InvalidResponse {
        reason: reason.into(),
    }
}

/// Validated AWS region (`^[a-z][a-z0-9-]{2,31}$`): the only form ever
/// interpolated into an AWS HTTPS URL. Private field + fallible
/// constructor, so a region string cannot be smuggled past validation
/// (a value containing `.`, `@`, `#`, or `/` would otherwise redirect
/// SigV4-signed requests to an unintended host).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AwsRegion(String);

impl AwsRegion {
    /// Validates `region` (`^[a-z][a-z0-9-]{2,31}$`).
    ///
    /// # Errors
    /// [`LlmLoginError::InvalidResponse`] when malformed.
    pub fn parse(region: &str) -> Result<Self, LlmLoginError> {
        validate_region(region)?;
        Ok(Self(region.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// AWS partition for this region (`aws-cn` for `cn-*`, `aws-us-gov`
    /// for `us-gov-*`, `aws` for commercial regions).
    #[must_use]
    pub fn partition(&self) -> &'static str {
        if self.0.starts_with("cn-") {
            "aws-cn"
        } else if self.0.starts_with("us-gov-") {
            "aws-us-gov"
        } else {
            "aws"
        }
    }

    /// AWS DNS suffix for this region's partition: `cn-` regions are
    /// `aws-cn` (`amazonaws.com.cn`), everything else is `aws`
    /// (`amazonaws.com`). `GovCloud` (`us-gov-*`) uses the standard suffix.
    #[must_use]
    pub fn dns_suffix(&self) -> &'static str {
        if self.0.starts_with("cn-") {
            "amazonaws.com.cn"
        } else {
            "amazonaws.com"
        }
    }

    /// Canonical Bedrock Runtime hostname (`bedrock-runtime.<region>.<suffix>`).
    #[must_use]
    pub fn bedrock_runtime_host(&self) -> String {
        format!("bedrock-runtime.{}.{}", self.0, self.dns_suffix())
    }

    /// Validated HTTPS Bedrock Runtime base URL with exact host/scheme/port checks.
    ///
    /// # Errors
    /// [`LlmLoginError::InvalidResponse`] if the constructed URL fails host verification.
    pub fn bedrock_runtime_url(&self) -> Result<Url, LlmLoginError> {
        verified_aws_https_url(&self.bedrock_runtime_host(), "/")
    }

    /// Canonical STS hostname (`sts.<region>.<suffix>`).
    #[must_use]
    pub fn sts_host(&self) -> String {
        format!("sts.{}.{}", self.0, self.dns_suffix())
    }

    /// Validated HTTPS STS endpoint URL with exact host/scheme/port checks.
    ///
    /// # Errors
    /// [`LlmLoginError::InvalidResponse`] if the constructed URL fails host verification.
    pub fn sts_url(&self) -> Result<Url, LlmLoginError> {
        verified_aws_https_url(&self.sts_host(), "/")
    }
}

/// Generates a server-owned, high-entropy Bedrock `ExternalId` bound to
/// `(tenant_id, connection_id)` with 244 bits of OS-backed CSPRNG entropy.
#[must_use]
pub fn generate_external_id(tenant_id: Uuid, connection_id: Uuid) -> String {
    format!(
        "factory-{}-{}-{}{}",
        tenant_id.simple(),
        connection_id.simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
    )
}

fn verified_aws_https_url(expected_host: &str, path: &str) -> Result<Url, LlmLoginError> {
    let url = Url::parse(&format!("https://{expected_host}{path}"))
        .map_err(|_| invalid("derived AWS endpoint URL is invalid"))?;
    if url.scheme() != "https"
        || url.host_str() != Some(expected_host)
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid("derived AWS endpoint URL failed host verification"));
    }
    Ok(url)
}

impl std::fmt::Display for AwsRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::ops::Deref for AwsRegion {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for AwsRegion {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Non-secret Bedrock enrollment config (`llm_providers.config_json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockConfig {
    pub role_arn: String,
    pub region: AwsRegion,
    /// Factory-generated confused-deputy token; the tenant's role trust
    /// policy must require it. Server-owned and mandatory: enrollment
    /// generates it (bound to the connection), callers may not supply
    /// or clear it, and `AssumeRole` always presents it.
    pub external_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBedrockConfig {
    role_arn: String,
    region: String,
    external_id: String,
}

impl BedrockConfig {
    /// Parses + validates `config_json`. Unknown keys are rejected so a
    /// typo (`rol_arn`) fails at enrollment, not at task start.
    ///
    /// # Errors
    /// [`LlmLoginError::InvalidResponse`] on any malformed field.
    pub fn parse(config: &Value) -> Result<Self, LlmLoginError> {
        let raw: RawBedrockConfig =
            serde_json::from_value(config.clone()).map_err(|e| invalid(e.to_string()))?;
        let arn_partition = validate_role_arn(&raw.role_arn)?;
        let region = AwsRegion::parse(&raw.region)?;
        if arn_partition != region.partition() {
            return Err(invalid(format!(
                "bedrock config `role_arn` partition `{arn_partition}` does not match region `{region}`"
            )));
        }
        // STS ExternalId bounds: 2..=1224 chars of [\w+=,.@-]. Mandatory:
        // an absent/empty external_id would let `AssumeRole` run without
        // the confused-deputy guard the tenant's trust policy requires.
        let id = &raw.external_id;
        let ok = (2..=1224).contains(&id.len())
            && id.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
            });
        if !ok {
            return Err(invalid("bedrock config `external_id` is malformed"));
        }
        Ok(Self {
            role_arn: raw.role_arn,
            region,
            external_id: raw.external_id,
        })
    }

    /// Runtime endpoint for this region (OpenAI-compatible surface).
    /// Partition-aware: `aws-cn` roles live under `amazonaws.com.cn`.
    /// Built only from the validated [`AwsRegion`] and the allowlisted
    /// partition suffix, so the resulting host is exactly
    /// `bedrock-runtime.<region>.<suffix>`.
    #[must_use]
    pub fn runtime_base(&self) -> String {
        let host = self.region.bedrock_runtime_host();
        let base = format!("https://{host}");
        // Defence in depth: the validated region + allowlisted suffix
        // make this infallible; an unexpected host is a programming
        // error, never a value to send credentials to.
        debug_assert!(self.region.bedrock_runtime_url().is_ok());
        base
    }
}

fn validate_role_arn(arn: &str) -> Result<&str, LlmLoginError> {
    // arn:<partition>:iam::<account>:role[/path]/<name> — account is
    // 12 digits; the resource part must be a role with a non-empty name.
    // arn:<partition>:iam::<account>:role[...] — split(':') yields an
    // empty region segment between "iam" and the account id.
    let mut parts = arn.split(':');
    let prefix_ok = parts.next() == Some("arn");
    let partition = parts
        .next()
        .filter(|p| matches!(*p, "aws" | "aws-cn" | "aws-us-gov"));
    let shaped = prefix_ok
        && partition.is_some()
        && parts.next() == Some("iam")
        && parts.next() == Some("")
        && parts
            .next()
            .is_some_and(|a| a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some_and(|r| {
            r.strip_prefix("role")
                .is_some_and(|t| t.starts_with('/') && t.len() > 1)
        })
        && parts.next().is_none();
    if arn.len() > 256
        || arn
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || !shaped
    {
        return Err(invalid("bedrock config `role_arn` is not an IAM role ARN"));
    }
    partition.ok_or_else(|| invalid("bedrock config `role_arn` is not an IAM role ARN"))
}

fn validate_region(region: &str) -> Result<(), LlmLoginError> {
    let ok = (3..=32).contains(&region.len())
        && region
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase())
        && !region.ends_with('-')
        && !region.contains("--")
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok {
        return Err(invalid("bedrock config `region` is malformed"));
    }
    Ok(())
}

/// Deployment AWS identity allowed to `sts:AssumeRole` tenant roles
/// (with each connection's `external_id`). Worker-side only; never
/// persisted by Factory.
#[derive(Clone)]
pub struct AwsCallerCredentials {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
}

impl AwsCallerCredentials {
    #[must_use]
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
    ) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: SecretString::from(secret_access_key.into()),
            session_token: session_token.map(SecretString::from),
        }
    }
}

impl std::fmt::Debug for AwsCallerCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCallerCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Short-lived federated credential materialized for one task grant.
/// Zeroized with the grant; joins only that task's redaction set.
#[derive(Clone)]
pub struct FederatedCredential {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
    pub region: AwsRegion,
    pub expires_at: DateTime<Utc>,
}

impl FederatedCredential {
    /// Every bearer of secret material, for per-task redaction.
    #[must_use]
    pub fn secret_values(&self) -> Vec<SecretString> {
        let mut values = vec![self.secret_access_key.clone()];
        if let Some(token) = &self.session_token {
            values.push(token.clone());
        }
        values
    }
}

impl std::fmt::Debug for FederatedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederatedCredential")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("region", &self.region)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Federation enrollment for Bedrock: no authorize URL, no code
/// exchange — enrollment is persisting validated non-secret config.
pub struct BedrockEnrollment;

#[async_trait::async_trait]
impl LlmProviderEnrollment for BedrockEnrollment {
    fn kind(&self) -> LlmProviderKind {
        LlmProviderKind::bedrock()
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

    async fn exchange(
        &self,
        _code: &str,
        _verifier: &str,
    ) -> Result<crate::llm_enrollment::MintedCredential, LlmLoginError> {
        Err(invalid(
            "bedrock is a federation provider: enroll config, do not log in",
        ))
    }

    fn validate_config(&self, config: &Value) -> Result<(), LlmLoginError> {
        BedrockConfig::parse(config).map(|_| ())
    }
}
