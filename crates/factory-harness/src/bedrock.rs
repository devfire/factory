//! Bedrock federation materialization (issue #52 Phase 3): at
//! grant-mint time, call `sts:AssumeRole` with the deployment's AWS
//! identity + the connection's non-secret config (`role_arn`,
//! `external_id`) for a ~15-minute credential. No caching — every task
//! re-assumes, so revocation (disable/disconnect/unbind, or removing
//! the trust) is effective at the next grant on every worker pod.
//! The minted credentials live only in the task's grant (`SigV4`) and
//! are zeroized with it; they are never persisted.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::llm_bedrock::{
    AwsCallerCredentials, AwsRegion, BedrockConfig, FederatedCredential, sigv4_sign_headers,
};
use factory_core::llm_provider::{
    CredentialResolveError, CredentialSource, LlmProviderConnection, ResolvedCredential,
};
use secrecy::SecretString;
use url::Url;

const STS_TIMEOUT: Duration = Duration::from_secs(15);
const STS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// STS XML responses are a few hundred bytes; cap at 64 KiB so a
/// misbehaving/compromised endpoint cannot buffer unbounded memory.
const MAX_STS_RESPONSE_BYTES: usize = 64 * 1024;
/// 15 minutes: covers a task grant without minting long-lived material.
const ASSUME_ROLE_DURATION_SECS: u32 = 900;

fn failed(reason: String) -> CredentialResolveError {
    CredentialResolveError::Failed { reason }
}

fn transient(reason: String) -> CredentialResolveError {
    CredentialResolveError::Transient { reason }
}

/// Percent-encodes one form value (unreserved set passes through).
fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                // Writing to a `String` is infallible.
                let written = write!(out, "%{byte:02X}");
                debug_assert!(written.is_ok());
            }
        }
    }
    out
}

/// Extracts `<tag>…</tag>` text content (STS XML is flat for the
/// fields we need; no XML parser dep for four tags).
fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_owned())
}

/// Reads an STS response body with a strict byte cap, propagating
/// transport/read errors as transient failures. Rejects bodies over
/// `MAX_STS_RESPONSE_BYTES` instead of buffering them unboundedly.
async fn read_capped_body(
    response: reqwest::Response,
    conn_id: &str,
) -> Result<String, CredentialResolveError> {
    use futures_util::StreamExt as _;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            transient(format!(
                "sts AssumeRole response for connection {conn_id} failed to read"
            ))
        })?;
        if body.len() + chunk.len() > MAX_STS_RESPONSE_BYTES {
            return Err(transient(format!(
                "sts AssumeRole response for connection {conn_id} exceeds size cap"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| {
        failed(format!(
            "sts AssumeRole response for connection {conn_id} is not UTF-8"
        ))
    })
}

fn parse_assume_role_xml(
    xml: &str,
    region: AwsRegion,
    conn_id: &str,
) -> Result<FederatedCredential, CredentialResolveError> {
    let missing = |tag: &str| {
        failed(format!(
            "sts AssumeRole response for connection {conn_id} missing <{tag}>"
        ))
    };
    let access_key_id = xml_tag(xml, "AccessKeyId").ok_or_else(|| missing("AccessKeyId"))?;
    let secret_access_key =
        xml_tag(xml, "SecretAccessKey").ok_or_else(|| missing("SecretAccessKey"))?;
    let session_token = xml_tag(xml, "SessionToken").ok_or_else(|| missing("SessionToken"))?;
    let expiration_raw = xml_tag(xml, "Expiration").ok_or_else(|| missing("Expiration"))?;
    let expires_at = DateTime::parse_from_rfc3339(&expiration_raw)
        .map(|ts| ts.with_timezone(&Utc))
        .map_err(|_| {
            failed(format!(
                "sts AssumeRole response for connection {conn_id} has invalid Expiration"
            ))
        })?;
    Ok(FederatedCredential {
        access_key_id,
        secret_access_key: SecretString::from(secret_access_key),
        session_token: Some(SecretString::from(session_token)),
        region,
        expires_at,
    })
}

/// [`CredentialSource`] for Bedrock federation connections.
pub struct BedrockFederatedSource {
    caller: AwsCallerCredentials,
    caller_region: AwsRegion,
    client: reqwest::Client,
    // Test-only endpoint override (wiremock); never set in production.
    endpoint: Option<String>,
}

impl std::fmt::Debug for BedrockFederatedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BedrockFederatedSource")
            .field("caller_region", &self.caller_region)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl BedrockFederatedSource {
    /// Builds the STS client with redirects disabled (`Policy::none()`):
    /// reqwest strips `Authorization` on cross-host redirects but NOT
    /// `X-Amz-Security-Token` (nor a 307/308 POST body), so following
    /// redirects would leak the caller's credentials. Connect + total
    /// timeouts bound every attempt.
    ///
    /// # Errors
    /// Propagates reqwest client construction failure.
    pub fn new(
        caller: AwsCallerCredentials,
        caller_region: AwsRegion,
    ) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(STS_CONNECT_TIMEOUT)
            .timeout(STS_TIMEOUT)
            .build()?;
        Ok(Self {
            caller,
            caller_region,
            client,
            endpoint: None,
        })
    }

    /// Test-only: point `AssumeRole` at a mock STS endpoint.
    #[must_use]
    pub fn with_endpoint_for_test(mut self, endpoint: String) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    fn sts_url(&self) -> String {
        self.endpoint.clone().unwrap_or_else(|| {
            format!(
                "https://sts.{}.{}",
                self.caller_region,
                self.caller_region.dns_suffix()
            )
        })
    }

    /// Expected STS host for the caller region (test endpoints exempt).
    fn expected_sts_host(&self) -> Option<String> {
        if self.endpoint.is_some() {
            None
        } else {
            Some(format!(
                "sts.{}.{}",
                self.caller_region,
                self.caller_region.dns_suffix()
            ))
        }
    }
}

#[async_trait]
impl CredentialSource for BedrockFederatedSource {
    async fn resolve(
        &self,
        conn: &LlmProviderConnection,
    ) -> Result<ResolvedCredential, CredentialResolveError> {
        if conn.secret_encrypted.is_some() {
            return Err(failed(format!(
                "connection {} has a stored secret; federation source handles config-only connections",
                conn.id
            )));
        }
        let config = BedrockConfig::parse(&conn.config_json).map_err(|e| {
            failed(format!(
                "connection {} bedrock config invalid: {e}",
                conn.id
            ))
        })?;
        let url = Url::parse(&self.sts_url()).map_err(|_| {
            failed(format!(
                "sts endpoint for connection {} is invalid",
                conn.id
            ))
        })?;
        // Verify the resolved host is exactly the STS host for the
        // validated caller region before sending SigV4-signed material.
        if let Some(expected) = self.expected_sts_host()
            && url.host_str() != Some(expected.as_str())
        {
            return Err(failed(format!(
                "sts endpoint for connection {} has unexpected host",
                conn.id
            )));
        }
        // Session name: factory-<connection short id> (STS pattern [\w+=,.@-]{2,64}).
        let session_name = format!(
            "factory-{}",
            conn.id
                .simple()
                .to_string()
                .chars()
                .take(16)
                .collect::<String>()
        );
        // `external_id` is mandatory (enforced by `BedrockConfig::parse`):
        // `AssumeRole` always presents the confused-deputy guard.
        let form = format!(
            "Action=AssumeRole&Version=2011-06-15&RoleArn={}&RoleSessionName={}&DurationSeconds={ASSUME_ROLE_DURATION_SECS}&ExternalId={}",
            form_encode(&config.role_arn),
            form_encode(&session_name),
            form_encode(&config.external_id),
        );
        let headers = vec![(
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        )];
        let now: DateTime<Utc> = std::time::SystemTime::now().into();
        let signed = sigv4_sign_headers(
            "POST",
            &url,
            &headers,
            form.as_bytes(),
            &self.caller,
            self.caller_region.as_str(),
            "sts",
            now,
        );
        let mut request = self
            .client
            .post(url.clone())
            .timeout(STS_TIMEOUT)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form);
        for (name, value) in signed {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|err| {
            transient(format!(
                "sts AssumeRole request for connection {} failed: {}",
                conn.id,
                if err.is_timeout() {
                    "timeout"
                } else {
                    "transport error"
                }
            ))
        })?;
        let status = response.status();
        // Bounded body read: propagate read errors instead of silently
        // treating a failed read as an empty (unparseable) document.
        let xml = read_capped_body(response, &conn.id.to_string()).await?;
        if !status.is_success() {
            // Surface only the AWS error code (no body echo: it can
            // carry request ids / account hints we do not need).
            let code = xml_tag(&xml, "Code").unwrap_or_else(|| "unknown".to_owned());
            let (map, code_label) = if status.as_u16() == 429 || status.is_server_error() {
                (transient as fn(String) -> CredentialResolveError, code)
            } else {
                (failed as fn(String) -> CredentialResolveError, code)
            };
            return Err(map(format!(
                "sts AssumeRole for connection {} denied: {code_label} (HTTP {})",
                conn.id,
                status.as_u16()
            )));
        }
        let federated = parse_assume_role_xml(&xml, config.region.clone(), &conn.id.to_string())?;
        Ok(ResolvedCredential {
            secret: SecretString::from(String::new()),
            expires_at: Some(federated.expires_at),
            federated: Some(federated),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_assume_role_response() {
        let xml = "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
            <AccessKeyId>ASIAEXAMPLE</AccessKeyId>\
            <SecretAccessKey>secretvalue</SecretAccessKey>\
            <SessionToken>tokenvalue</SessionToken>\
            <Expiration>2026-12-19T04:00:00Z</Expiration>\
            </Credentials></AssumeRoleResult></AssumeRoleResponse>";
        let cred =
            parse_assume_role_xml(xml, AwsRegion::parse("eu-west-1").unwrap(), "conn-1").unwrap();
        assert_eq!(cred.access_key_id, "ASIAEXAMPLE");
        assert_eq!(cred.region.as_str(), "eu-west-1");
        assert_eq!(cred.secret_values().len(), 2);
        assert!(
            parse_assume_role_xml("<x/>", AwsRegion::parse("eu-west-1").unwrap(), "conn-1")
                .is_err()
        );
    }

    #[test]
    fn form_encodes_arn() {
        assert_eq!(
            form_encode("arn:aws:iam::123456789012:role/a b"),
            "arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fa%20b"
        );
    }
}
