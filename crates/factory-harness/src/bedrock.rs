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
    CredentialMaterial, CredentialResolveError, CredentialSource, LlmProviderConnection,
    ResolvedCredential,
};
use secrecy::SecretString;
use url::Url;
use zeroize::Zeroizing;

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
    let start = xml.find(&open)?.checked_add(open.len())?;
    let rel_end = xml.get(start..)?.find(&close)?;
    let end = start.checked_add(rel_end)?;
    Some(xml.get(start..end)?.to_owned())
}

/// Sanitizes an STS `<Code>` value before surfacing it in an error message
/// so an unexpected or malicious response cannot inject control characters
/// or oversized strings into logs.
fn sanitize_error_code(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return "unknown".to_owned();
    }
    trimmed.to_owned()
}

/// Reads an STS response body with a strict byte cap, propagating
/// transport/read errors as transient failures. Rejects bodies over
/// `MAX_STS_RESPONSE_BYTES` instead of buffering them unboundedly, and
/// wipes the temporary XML buffer on drop (it carries temporary AWS
/// secret credentials).
async fn read_capped_body(
    response: reqwest::Response,
    conn_id: &str,
) -> Result<Zeroizing<String>, CredentialResolveError> {
    use futures_util::StreamExt as _;
    if response
        .content_length()
        .is_some_and(|len| len > MAX_STS_RESPONSE_BYTES as u64)
    {
        return Err(transient(format!(
            "sts AssumeRole response for connection {conn_id} exceeds size cap"
        )));
    }
    let mut body = Zeroizing::new(Vec::new());
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            transient(format!(
                "sts AssumeRole response for connection {conn_id} failed to read"
            ))
        })?;
        if body
            .len()
            .checked_add(chunk.len())
            .is_none_or(|total| total > MAX_STS_RESPONSE_BYTES)
        {
            return Err(transient(format!(
                "sts AssumeRole response for connection {conn_id} exceeds size cap"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    let raw = std::mem::take(&mut *body);
    String::from_utf8(raw).map(Zeroizing::new).map_err(|_| {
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
    let access_key_id = xml_tag(xml, "AccessKeyId")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| missing("AccessKeyId"))?;
    let secret_access_key = xml_tag(xml, "SecretAccessKey")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| missing("SecretAccessKey"))?;
    let session_token = xml_tag(xml, "SessionToken")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| missing("SessionToken"))?;
    let expiration_raw = xml_tag(xml, "Expiration")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| missing("Expiration"))?;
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

    fn resolve_sts_url(&self, conn_id: uuid::Uuid) -> Result<Url, CredentialResolveError> {
        if let Some(endpoint) = &self.endpoint {
            return Url::parse(endpoint)
                .map_err(|_| failed(format!("sts endpoint for connection {conn_id} is invalid")));
        }
        // Verify the resolved scheme, host, and port match the STS endpoint
        // for the validated caller region before sending SigV4-signed material.
        self.caller_region.sts_url().map_err(|_| {
            failed(format!(
                "sts endpoint for connection {conn_id} failed host verification"
            ))
        })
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
        let url = self.resolve_sts_url(conn.id)?;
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
            // Surface only the sanitized AWS error code (no body echo: it can
            // carry request ids / account hints we do not need).
            let code = xml_tag(&xml, "Code")
                .map_or_else(|| "unknown".to_owned(), |raw| sanitize_error_code(&raw));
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
        let expires_at = Some(federated.expires_at);
        Ok(ResolvedCredential {
            material: CredentialMaterial::Federated(federated),
            expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::llm_provider::LlmProviderKind;
    use secrecy::ExposeSecret as _;
    use uuid::Uuid;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_bedrock_conn() -> LlmProviderConnection {
        let now = Utc::now();
        LlmProviderConnection {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            kind: LlmProviderKind::bedrock(),
            display_name: "Bedrock test".to_owned(),
            key_label: None,
            account_label: None,
            config_json: serde_json::json!({
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "eu-west-1",
                "external_id": "factory-tenant-conn-secret1234"
            }),
            secret_encrypted: None,
            key_id: None,
            provider_expires_at: None,
            local_expires_at: None,
            spend_ceiling_micros_usd: None,
            spent_micros_usd: 0,
            last_validated_at: None,
            enabled: true,
            connected_by_user_id: None,
            created_by_user_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_source(endpoint: String) -> BedrockFederatedSource {
        let caller = AwsCallerCredentials::new(
            "AKIAEXAMPLE",
            "caller-secret-key",
            Some("caller-session-token".to_owned()),
        );
        BedrockFederatedSource::new(caller, AwsRegion::parse("us-east-1").unwrap())
            .unwrap()
            .with_endpoint_for_test(endpoint)
    }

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
        let empty_key = "<Credentials><AccessKeyId></AccessKeyId>\
            <SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken>\
            <Expiration>2026-12-19T04:00:00Z</Expiration></Credentials>";
        assert!(
            parse_assume_role_xml(empty_key, AwsRegion::parse("eu-west-1").unwrap(), "conn-1")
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

    #[tokio::test]
    async fn assume_role_sends_external_id_and_sigv4_headers() {
        let sts = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
                <AccessKeyId>ASIATEST123</AccessKeyId>\
                <SecretAccessKey>minted-secret</SecretAccessKey>\
                <SessionToken>minted-token</SessionToken>\
                <Expiration>2030-01-01T00:00:00Z</Expiration>\
                </Credentials></AssumeRoleResult></AssumeRoleResponse>",
            ))
            .expect(1)
            .mount(&sts)
            .await;

        let conn = sample_bedrock_conn();
        let resolved = test_source(sts.uri()).resolve(&conn).await.unwrap();
        let CredentialMaterial::Federated(federated) = resolved.material else {
            panic!("expected federated credential material");
        };
        assert_eq!(federated.access_key_id, "ASIATEST123");
        assert_eq!(federated.secret_access_key.expose_secret(), "minted-secret");
        assert_eq!(
            federated
                .session_token
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            Some("minted-token")
        );
        assert_eq!(federated.region.as_str(), "eu-west-1");

        let requests = sts.received_requests().await.unwrap();
        let req = requests.first().expect("one STS POST");
        let body = String::from_utf8(req.body.clone()).unwrap();
        assert!(body.contains("Action=AssumeRole"), "{body}");
        assert!(
            body.contains("ExternalId=factory-tenant-conn-secret1234"),
            "{body}"
        );
        assert!(
            req.headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 ")),
            "missing SigV4 Authorization header"
        );
        assert_eq!(
            req.headers
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok()),
            Some("caller-session-token")
        );
    }

    #[tokio::test]
    async fn sts_redirect_is_refused_without_leaking_caller_token() {
        let sts = MockServer::start().await;
        let attacker = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/steal", attacker.uri())),
            )
            .expect(1)
            .mount(&sts)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&attacker)
            .await;

        let err = test_source(sts.uri())
            .resolve(&sample_bedrock_conn())
            .await
            .expect_err("STS 307 redirect must be refused");
        assert!(
            matches!(err, CredentialResolveError::Failed { .. }),
            "unexpected error: {err:?}"
        );
        assert!(
            attacker.received_requests().await.unwrap().is_empty(),
            "redirect target must never receive X-Amz-Security-Token or POST body"
        );
    }

    #[tokio::test]
    async fn sts_oversized_response_is_rejected() {
        let sts = MockServer::start().await;
        let oversized = "x".repeat(MAX_STS_RESPONSE_BYTES + 1);
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(oversized))
            .expect(1)
            .mount(&sts)
            .await;

        let err = test_source(sts.uri())
            .resolve(&sample_bedrock_conn())
            .await
            .expect_err("oversized STS body must be rejected");
        let CredentialResolveError::Transient { reason } = err else {
            panic!("expected Transient size-cap error, got {err:?}");
        };
        assert!(reason.contains("exceeds size cap"), "{reason}");
    }

    #[tokio::test]
    async fn sts_error_surfaces_sanitized_code_without_body_echo() {
        let sts = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(403).set_body_string(
                "<ErrorResponse><Error><Code>AccessDenied</Code>\
                <Message>sensitive-account-hint-999999999999</Message></Error></ErrorResponse>",
            ))
            .expect(1)
            .mount(&sts)
            .await;

        let err = test_source(sts.uri())
            .resolve(&sample_bedrock_conn())
            .await
            .expect_err("403 must fail");
        let msg = err.to_string();
        assert!(msg.contains("AccessDenied"), "{msg}");
        assert!(
            !msg.contains("sensitive-account-hint"),
            "must not echo STS error body: {msg}"
        );
    }
}
