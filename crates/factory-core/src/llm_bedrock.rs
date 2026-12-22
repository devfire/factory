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

    /// AWS DNS suffix for this region's partition: `cn-` regions are
    /// `aws-cn` (`amazonaws.com.cn`), everything else is `aws`
    /// (`amazonaws.com`). GovCloud (`us-gov-*`) uses the standard suffix.
    #[must_use]
    pub fn dns_suffix(&self) -> &'static str {
        if self.0.starts_with("cn-") {
            "amazonaws.com.cn"
        } else {
            "amazonaws.com"
        }
    }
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
        validate_role_arn(&raw.role_arn)?;
        let region = AwsRegion::parse(&raw.region)?;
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
        let suffix = match self.role_arn.split(':').nth(1) {
            Some("aws-cn") => "amazonaws.com.cn",
            _ => self.region.dns_suffix(),
        };
        let base = format!("https://bedrock-runtime.{}.{suffix}", self.region);
        // Defence in depth: the validated region + allowlisted suffix
        // make this infallible; an unexpected host is a programming
        // error, never a value to send credentials to.
        debug_assert_eq!(
            Url::parse(&base)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned)),
            Some(format!("bedrock-runtime.{}.{suffix}", self.region)),
            "bedrock runtime host derivation"
        );
        base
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

/// RFC 3986 percent-encoding (unreserved set passes through).
fn sigv4_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                let written = write!(out, "%{byte:02X}");
                debug_assert!(written.is_ok());
            }
        }
    }
    out
}

/// Canonical URI: empty path normalizes to `/`; each segment is
/// SigV4-encoded from its (already-encoded) URL form, so a `%` in the
/// URL becomes `%25` (double-encoding) and a literal `:` (e.g. in a
/// Bedrock model id) becomes `%3A`. `/` separators are preserved.
fn canonical_uri(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    path.split('/')
        .map(sigv4_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// Canonical query: each name/value is SigV4-encoded, pairs are sorted
/// by encoded name then encoded value, and joined with `&`. A bare
/// flag (`?flag`) canonicalizes to `flag=`.
fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (sigv4_encode(name), sigv4_encode(value))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Trims leading/trailing whitespace and collapses interior runs of
/// ASCII whitespace to a single space (`trimall` in SigV4 terms).
fn collapse_header_whitespace(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;
    for ch in value.chars() {
        if ch.is_ascii_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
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
    // `host` includes a non-default port; the default port is omitted
    // per the SigV4 canonical-request rules.
    let host = match (url.host_str().unwrap_or_default(), url.port()) {
        (host, Some(port)) => format!("{host}:{port}"),
        (host, None) => host.to_owned(),
    };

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
        canonical.push((lower, collapse_header_whitespace(value)));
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
    let canonical_request = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        canonical_uri(url.path()),
        canonical_query(url.query().unwrap_or_default())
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
        // external_id is mandatory: absent or empty must be rejected
        // (AssumeRole without it defeats the confused-deputy guard).
        let no_external = serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/x", "region": "us-east-1"
        });
        assert!(BedrockConfig::parse(&no_external).is_err());
        let empty_external = serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/x", "region": "us-east-1",
            "external_id": ""
        });
        assert!(BedrockConfig::parse(&empty_external).is_err());
        // Region smuggling attempts are rejected by the newtype.
        for region in [
            "us-east-1.evil.com",
            "us-east-1@evil.com",
            "a/b",
            "us#1",
            "US-EAST-1",
        ] {
            assert!(AwsRegion::parse(region).is_err(), "region {region}");
        }
        assert_eq!(
            AwsRegion::parse("cn-north-1").unwrap().dns_suffix(),
            "amazonaws.com.cn"
        );
        assert_eq!(
            AwsRegion::parse("eu-west-1").unwrap().dns_suffix(),
            "amazonaws.com"
        );
    }

    #[test]
    fn bedrock_runtime_base_is_partition_aware() {
        let cn = serde_json::json!({
            "role_arn": "arn:aws-cn:iam::123456789012:role/x", "region": "cn-north-1",
            "external_id": "factory-abc"
        });
        assert_eq!(
            BedrockConfig::parse(&cn).unwrap().runtime_base(),
            "https://bedrock-runtime.cn-north-1.amazonaws.com.cn"
        );
        let aws = serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/x", "region": "eu-west-1",
            "external_id": "factory-abc"
        });
        assert_eq!(
            BedrockConfig::parse(&aws).unwrap().runtime_base(),
            "https://bedrock-runtime.eu-west-1.amazonaws.com"
        );
    }

    #[test]
    fn sigv4_canonicalization_rules() {
        assert_eq!(canonical_uri(""), "/");
        assert_eq!(canonical_uri("/model/a:b"), "/model/a%3Ab");
        // Already-encoded % is double-encoded.
        assert_eq!(canonical_uri("/model/a%3Ab"), "/model/a%253Ab");
        assert_eq!(canonical_query("b=2&a=1"), "a=1&b=2");
        assert_eq!(canonical_query("b=2&b=1"), "b=1&b=2");
        assert_eq!(canonical_query("flag"), "flag=");
        assert_eq!(collapse_header_whitespace("  a\t  b   c "), "a b c");
        assert_eq!(collapse_header_whitespace(""), "");
        // Non-default port is part of the signed host.
        let url = Url::parse("https://iam.amazonaws.com:8443/?Action=ListUsers").unwrap();
        let creds = AwsCallerCredentials::new("AKIDEXAMPLE", "secret", None);
        let now = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
        let headers = sigv4_sign_headers("GET", &url, &[], b"", &creds, "us-east-1", "iam", now);
        let auth = headers
            .iter()
            .find(|(n, _)| n == "authorization")
            .unwrap()
            .1
            .clone();
        assert!(auth.contains("SignedHeaders=host;"), "{auth}");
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
