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
use uuid::Uuid;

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

/// RFC 3986 percent-encoding of raw bytes (unreserved set passes through,
/// uppercase hex for all other octets).
fn sigv4_encode_bytes(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input {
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

/// RFC 3986 percent-encoding (unreserved set passes through).
fn sigv4_encode(input: &str) -> String {
    sigv4_encode_bytes(input.as_bytes())
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes valid `%XX` sequences into raw bytes without turning `+`
/// into space (RFC 3986 / `SigV4` semantics). Malformed `%` escapes pass through
/// as literal `%` bytes so the subsequent encoder emits `%25`.
fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(byte);
        i += 1;
    }
    out
}

/// Canonical URI: empty path normalizes to `/`.
///
/// For non-S3 services (`single_encode == false`, including Bedrock/STS/IAM),
/// each wire segment is SigV4-encoded directly (`PercentEncodingMode::Double`),
/// so a literal `:` becomes `%3A` and an already-encoded `%3A` becomes `%253A`.
/// For S3 (`single_encode == true`), each segment is percent-decoded first and
/// then encoded once (`PercentEncodingMode::Single`). `/` separators are preserved.
fn canonical_uri(path: &str, single_encode: bool) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let normalized = path
        .split('/')
        .map(|segment| {
            if single_encode {
                sigv4_encode_bytes(&percent_decode_bytes(segment))
            } else {
                sigv4_encode(segment)
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    if normalized.starts_with('/') {
        normalized
    } else {
        format!("/{normalized}")
    }
}

/// Canonical query: each raw name/value is percent-decoded (without `+` -> space)
/// and RFC 3986 normalized once, then sorted by encoded name and encoded value
/// and joined with `&`. A bare flag (`?flag`) canonicalizes to `flag=`.
fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                sigv4_encode_bytes(&percent_decode_bytes(name)),
                sigv4_encode_bytes(&percent_decode_bytes(value)),
            )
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
/// ASCII whitespace to a single space (`trimall` in `SigV4` terms).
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
        canonical_uri(url.path(), service == "s3"),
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
        // Region smuggling attempts and invalid DNS labels are rejected by the newtype.
        for region in [
            "us-east-1.evil.com",
            "us-east-1@evil.com",
            "a/b",
            "us#1",
            "US-EAST-1",
            "us-east-1-",
            "us--east-1",
            "ab",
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
        assert_eq!(
            AwsRegion::parse("us-gov-west-1").unwrap().partition(),
            "aws-us-gov"
        );
        assert_eq!(
            AwsRegion::parse("cn-north-1")
                .unwrap()
                .sts_url()
                .unwrap()
                .as_str(),
            "https://sts.cn-north-1.amazonaws.com.cn/"
        );
        assert_eq!(
            AwsRegion::parse("eu-west-1")
                .unwrap()
                .bedrock_runtime_url()
                .unwrap()
                .as_str(),
            "https://bedrock-runtime.eu-west-1.amazonaws.com/"
        );
        // Role ARN partition must match the configured region's partition.
        for mismatched in [
            serde_json::json!({
                "role_arn": "arn:aws-cn:iam::123456789012:role/x",
                "region": "us-east-1",
                "external_id": "factory-abc"
            }),
            serde_json::json!({
                "role_arn": "arn:aws:iam::123456789012:role/x",
                "region": "cn-north-1",
                "external_id": "factory-abc"
            }),
            serde_json::json!({
                "role_arn": "arn:aws-us-gov:iam::123456789012:role/x",
                "region": "us-east-1",
                "external_id": "factory-abc"
            }),
        ] {
            assert!(
                BedrockConfig::parse(&mismatched).is_err(),
                "partition mismatch must fail: {mismatched}"
            );
        }
        // Server-generated external_id is bound to (tenant_id, connection_id)
        // with high CSPRNG entropy and round-trips through BedrockConfig::parse.
        let tenant = Uuid::new_v4();
        let conn = Uuid::new_v4();
        let ext_a = generate_external_id(tenant, conn);
        let ext_b = generate_external_id(tenant, conn);
        assert_ne!(ext_a, ext_b);
        assert!(ext_a.starts_with(&format!("factory-{}-{}-", tenant.simple(), conn.simple())));
        assert!(ext_a.len() >= 130);
        let generated_cfg = serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/x",
            "region": "us-east-1",
            "external_id": ext_a
        });
        assert!(BedrockConfig::parse(&generated_cfg).is_ok());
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
        assert_eq!(canonical_uri("", false), "/");
        assert_eq!(canonical_uri("/model/a:b", false), "/model/a%3Ab");
        // Non-S3 services double-encode already percent-encoded path segments.
        assert_eq!(canonical_uri("/model/a%3Ab", false), "/model/a%253Ab");
        // S3 normalizes and single-encodes path segments.
        assert_eq!(canonical_uri("/bucket/a%3ab/%7e", true), "/bucket/a%3Ab/~");
        // Query parameters are percent-decoded then single-encoded (never double-encoded)
        // and sorted by encoded key then encoded value.
        assert_eq!(canonical_query("b=2&a=1"), "a=1&b=2");
        assert_eq!(canonical_query("b=2&b=1"), "b=1&b=2");
        assert_eq!(canonical_query("flag"), "flag=");
        assert_eq!(canonical_query("k=a%2Bb"), "k=a%2Bb");
        assert_eq!(canonical_query("k=a+b"), "k=a%2Bb");
        assert_eq!(canonical_query("k=hello%20world"), "k=hello%20world");
        assert_eq!(canonical_query("p=%2f%7e&a=100%"), "a=100%25&p=%2F~");
        assert_eq!(collapse_header_whitespace("  a\t  b   c "), "a b c");
        assert_eq!(collapse_header_whitespace(""), "");
        // Non-default port changes the signed host (signature differs from default 443).
        let url_default = Url::parse("https://iam.amazonaws.com:443/?Action=ListUsers").unwrap();
        let url_bare = Url::parse("https://iam.amazonaws.com/?Action=ListUsers").unwrap();
        let url_custom = Url::parse("https://iam.amazonaws.com:8443/?Action=ListUsers").unwrap();
        let creds = AwsCallerCredentials::new("AKIDEXAMPLE", "secret", Some("tok-1".to_owned()));
        let now = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
        let auth_of = |url: &Url| {
            sigv4_sign_headers("GET", url, &[], b"", &creds, "us-east-1", "iam", now)
                .into_iter()
                .find(|(n, _)| n == "authorization")
                .unwrap()
                .1
        };
        let auth_default = auth_of(&url_default);
        let auth_bare = auth_of(&url_bare);
        let auth_custom = auth_of(&url_custom);
        assert_eq!(auth_default, auth_bare);
        assert_ne!(auth_custom, auth_bare);
        assert!(
            auth_custom.contains("SignedHeaders=host;x-amz-date;x-amz-security-token"),
            "{auth_custom}"
        );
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
