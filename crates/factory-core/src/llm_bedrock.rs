//! Bedrock federation types + `SigV4` signing (issue #52 Phase 3).
//!
//! Enrollment stores only non-secret config (`role_arn`, `region`,
//! Factory-generated `external_id`) in `config_json` — zero long-lived
//! secret in Postgres. At grant-mint time the worker calls
//! `sts:AssumeRole` with the deployment's own AWS identity plus that
//! `external_id`, yielding a ~15-minute credential that materializes
//! into the task's grant (never cached, never persisted). The proxy
//! then presents it to Bedrock Runtime's OpenAI-compatible endpoint,
//! SigV4-signed per request.
//!
//! The HTTP leg of `AssumeRole` lives with the harness-side
//! `CredentialSource` impl (provider HTTP clients stay out of core,
//! mirroring `OpenRouterEnrollment` in factory-api); this module is
//! pure types, validation, and signing.

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use url::Url;

use zeroize::Zeroizing;

use crate::llm_enrollment::{LlmLoginError, LlmProviderEnrollment, LlmProviderKind};

fn invalid(reason: impl Into<String>) -> LlmLoginError {
    LlmLoginError::InvalidResponse {
        reason: reason.into(),
    }
}

/// Non-secret Bedrock enrollment config (`llm_providers.config_json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockConfig {
    pub role_arn: String,
    pub region: String,
    /// Factory-generated confused-deputy token; the tenant's role trust
    /// policy must require it. `None` only for hand-written rows — the
    /// enroll endpoint generates one when absent.
    pub external_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBedrockConfig {
    role_arn: String,
    region: String,
    #[serde(default)]
    external_id: Option<String>,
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
        validate_role_arn(&raw.role_arn)?;
        validate_region(&raw.region)?;
        if let Some(id) = &raw.external_id {
            // STS ExternalId bounds: 2..=1224 chars of [\w+=,.@-].
            let ok = (2..=1224).contains(&id.len())
                && id.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
                });
            if !ok {
                return Err(invalid("bedrock config `external_id` is malformed"));
            }
        }
        Ok(Self {
            role_arn: raw.role_arn,
            region: raw.region,
            external_id: raw.external_id,
        })
    }

    /// Runtime endpoint for this region (OpenAI-compatible surface).
    #[must_use]
    pub fn runtime_base(&self) -> String {
        format!("https://bedrock-runtime.{}.amazonaws.com", self.region)
    }
}

fn validate_role_arn(arn: &str) -> Result<(), LlmLoginError> {
    // arn:<partition>:iam::<account>:role[/path]/<name> — account is
    // 12 digits; the resource part must be a role with a non-empty name.
    // arn:<partition>:iam::<account>:role[...] — split(':') yields an
    // empty region segment between "iam" and the account id.
    let mut parts = arn.split(':');
    let shaped = parts.next() == Some("arn")
        && parts
            .next()
            .is_some_and(|p| matches!(p, "aws" | "aws-cn" | "aws-us-gov"))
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
    Ok(())
}

fn validate_region(region: &str) -> Result<(), LlmLoginError> {
    let ok = (3..=32).contains(&region.len())
        && region
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase())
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
    pub region: String,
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

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// HMAC-SHA256 (RFC 2104) over `sha2` — avoids a dedicated dep for the
/// four `SigV4` signing keys.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // Key material lives in `Zeroizing` buffers so the padded key block
    // and the ipad/opad pads are wiped on drop instead of lingering on
    // the stack/heap.
    let mut block = Zeroizing::new([0u8; 64]);
    let hashed: Zeroizing<[u8; 32]>;
    let key_block: &[u8] = if key.len() > 64 {
        hashed = Zeroizing::new(Sha256::digest(key).into());
        &hashed[..]
    } else {
        key
    };
    // key_block is at most 64 bytes (hashed above when longer).
    for (dst, src) in block.iter_mut().zip(key_block.iter()) {
        *dst = *src;
    }
    let ipad = Zeroizing::new(block.map(|b| b ^ 0x36));
    let mut inner = Sha256::new();
    inner.update(&ipad[..]);
    inner.update(data);
    let inner_hash: Zeroizing<[u8; 32]> = Zeroizing::new(inner.finalize().into());
    let opad = Zeroizing::new(block.map(|b| b ^ 0x5c));
    let mut outer = Sha256::new();
    outer.update(&opad[..]);
    outer.update(&inner_hash[..]);
    outer.finalize().into()
}

fn sigv4_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let secret_key = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = Zeroizing::new(hmac_sha256(secret_key.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date[..], region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region[..], service.as_bytes()));
    hmac_sha256(&k_service[..], b"aws4_request")
}

/// Signs one request SigV4-style and returns the headers to set
/// (`X-Amz-Date`, `X-Amz-Content-Sha256`, `X-Amz-Security-Token` when a
/// session token exists, and `Authorization`). `headers` are the
/// request's existing headers (name/value, any case); duplicate names
/// are comma-joined per the canonical-request rules. The `host` header
/// is taken from `url`, never from `headers`.
// The eight parameters are exactly the SigV4 canonical-request inputs;
// grouping them would hide what gets signed.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn sigv4_sign_headers(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: &[u8],
    creds: &AwsCallerCredentials,
    region: &str,
    service: &str,
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    let date = now.format("%Y%m%d").to_string();
    let amz_date = format!("{}T{}Z", now.format("%Y%m%d"), now.format("%H%M%S"));
    let payload_hash = sha256_hex(body);
    let host = url.host_str().unwrap_or_default().to_owned();

    // Canonical headers: signed set = host + x-amz-* we set + caller
    // headers (lowercased, values trimmed, duplicates joined), sorted.
    // The payload-hash header is signed only for S3 (its requirement);
    // other services sign the hash in the canonical request only.
    let mut canonical: Vec<(String, String)> = vec![
        ("host".to_owned(), host),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    if service == "s3" {
        canonical.push(("x-amz-content-sha256".to_owned(), payload_hash.clone()));
    }
    if let Some(token) = &creds.session_token {
        canonical.push((
            "x-amz-security-token".to_owned(),
            token.expose_secret().to_owned(),
        ));
    }
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" || lower == "authorization" || lower.starts_with("x-amz-") {
            continue;
        }
        canonical.push((lower, value.trim().to_owned()));
    }
    canonical.sort_by(|a, b| a.0.cmp(&b.0));
    let mut merged: Vec<(String, String)> = Vec::with_capacity(canonical.len());
    for (name, value) in canonical {
        match merged.last_mut() {
            Some((last_name, last_value)) if *last_name == name => {
                last_value.push(',');
                last_value.push_str(&value);
            }
            _ => merged.push((name, value)),
        }
    }
    let signed_headers = merged
        .iter()
        .map(|(n, _)| n.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical_headers = String::new();
    for (name, value) in &merged {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
    }
    let query = url.query().unwrap_or_default();
    let canonical_request = format!(
        "{method}\n{}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        url.path()
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key = Zeroizing::new(sigv4_key(
        creds.secret_access_key.expose_secret(),
        &date,
        region,
        service,
    ));
    let signature = hex::encode(hmac_sha256(&signing_key[..], string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        creds.access_key_id, signature
    );
    let mut out = vec![
        ("x-amz-date".to_owned(), amz_date),
        ("authorization".to_owned(), authorization),
    ];
    if service == "s3" {
        out.push(("x-amz-content-sha256".to_owned(), payload_hash));
    }
    if let Some(token) = &creds.session_token {
        out.push((
            "x-amz-security-token".to_owned(),
            token.expose_secret().to_owned(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn bedrock_config_validation() {
        let ok = serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
            "region": "us-east-1",
            "external_id": "factory-abc"
        });
        assert!(BedrockConfig::parse(&ok).is_ok());
        // Unknown key (typo) rejected; missing role rejected; bad region.
        let typo = serde_json::json!({"rol_arn": "arn:aws:iam::123456789012:role/x", "region": "us-east-1"});
        assert!(BedrockConfig::parse(&typo).is_err());
        let bad_region = serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/x", "region": "US EAST"
        });
        assert!(BedrockConfig::parse(&bad_region).is_err());
        let bad_arn = serde_json::json!({
            "role_arn": "arn:aws:iam::123:role/x", "region": "us-east-1"
        });
        assert!(BedrockConfig::parse(&bad_arn).is_err());
    }

    #[test]
    fn sigv4_matches_aws_documentation_example() {
        // AWS SigV4 documentation worked example (IAM ListUsers,
        // 2015-08-30T12:36:00Z): signature is published verbatim.
        let creds = AwsCallerCredentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
        );
        let url =
            Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08").unwrap();
        let now = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
        let headers = sigv4_sign_headers(
            "GET",
            &url,
            &[(
                "content-type".to_owned(),
                "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
            )],
            b"",
            &creds,
            "us-east-1",
            "iam",
            now,
        );
        let auth = headers
            .iter()
            .find(|(n, _)| n == "authorization")
            .unwrap()
            .1
            .clone();
        assert!(
            auth.ends_with(
                "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
            ),
            "unexpected Authorization: {auth}"
        );
    }
}
