//! Sends encoded batches to a Collector over pinned HTTPS.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use factory_core::egress::{AddressScope, EgressHost, EgressNetworkPolicy, EgressResolveError};
use factory_core::llm_crypto::SecretDecryptionRing;
use factory_core::trace::{
    ExportBatch, ExportError, ExportTarget, SealedHeaders, StoredAuth, TraceExporter,
    TraceSigningKeyStore,
};
use factory_egress::{ClientTimeouts, PinnedEgressResolver, outbound_client, read_body_capped};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse;
use prost::Message as _;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use url::Url;

use crate::mapping::encode_batch;
use crate::signer::Signer;

const TIMEOUTS: ClientTimeouts = ClientTimeouts {
    connect: Duration::from_secs(5),
    total: Some(Duration::from_secs(10)),
    read: None,
};
/// A success reply is a few bytes; anything larger is not read.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default)]
pub struct OtlpConfig {
    /// `host:port`s that may resolve to private addresses.
    pub private_allowlist: Vec<EgressHost>,
    /// PEM certificates trusted besides the bundled public roots.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Opens supplied credentials. Without it, such destinations fail.
    pub secrets: Option<Arc<SecretDecryptionRing>>,
}

#[derive(Debug, thiserror::Error)]
pub enum OtlpError {
    #[error("invalid OTLP CA certificate or TLS configuration: {0}")]
    Client(#[from] reqwest::Error),
    #[error("the OTLP CA file holds no certificate")]
    NoCertificate,
}

pub struct OtlpExporter {
    policy: EgressNetworkPolicy,
    public: reqwest::Client,
    private: reqwest::Client,
    signer: Signer,
    secrets: Option<Arc<SecretDecryptionRing>>,
}

fn client(
    scope: AddressScope,
    roots: &[reqwest::Certificate],
) -> Result<reqwest::Client, OtlpError> {
    let mut builder = outbound_client(&TIMEOUTS)
        .https_only(true)
        // A proxy would resolve names itself, past the pinned resolver.
        .no_proxy()
        .dns_resolver(Arc::new(PinnedEgressResolver::new(scope)));
    for root in roots {
        builder = builder.add_root_certificate(root.clone());
    }
    Ok(builder.build()?)
}

/// The typed egress refusal behind a reqwest send error, if any. The pinned
/// resolver returns [`EgressResolveError`] as its boxed error; reqwest and
/// hyper wrap it in several layers, so walk the whole source chain.
fn egress_error(error: &reqwest::Error) -> Option<&EgressResolveError> {
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        if let Some(found) = inner.downcast_ref::<EgressResolveError>() {
            return Some(found);
        }
        source = inner.source();
    }
    None
}

/// A header value that is kept out of debug output and HPACK tables.
fn secret_value(value: &str) -> Result<HeaderValue, ExportError> {
    let mut value = HeaderValue::from_str(value).map_err(|_| ExportError::Credential)?;
    value.set_sensitive(true);
    Ok(value)
}

/// The traces path under an OTLP base URL.
fn traces_url(endpoint: &str) -> Result<Url, ExportError> {
    let mut url = Url::parse(endpoint).map_err(|_| ExportError::Blocked)?;
    let path = url.path().trim_end_matches('/');
    if !path.ends_with("/v1/traces") {
        let path = format!("{path}/v1/traces");
        url.set_path(&path);
    }
    Ok(url)
}

impl OtlpExporter {
    /// # Errors
    /// [`OtlpError`] for an unreadable CA bundle.
    pub fn new(config: OtlpConfig, keys: Arc<dyn TraceSigningKeyStore>) -> Result<Self, OtlpError> {
        let roots = match &config.ca_cert_pem {
            Some(pem) => {
                let roots = reqwest::Certificate::from_pem_bundle(pem)?;
                if roots.is_empty() {
                    return Err(OtlpError::NoCertificate);
                }
                roots
            }
            None => Vec::new(),
        };
        Ok(Self {
            policy: EgressNetworkPolicy::new(config.private_allowlist),
            public: client(AddressScope::Public, &roots)?,
            private: client(AddressScope::PrivateAllowed, &roots)?,
            signer: Signer::new(keys),
            secrets: config.secrets,
        })
    }

    /// The supplied headers of a destination, opened for this send only.
    fn supplied_headers(
        &self,
        target: &ExportTarget,
        boxed: &SealedHeaders,
    ) -> Result<HeaderMap, ExportError> {
        let Some(ring) = &self.secrets else {
            tracing::warn!("trace export needs FACTORY_SECRET_DECRYPTION_KEYS");
            return Err(ExportError::Credential);
        };
        let opened = boxed
            .open(ring, target.tenant_id, target.id, &target.endpoint)
            .map_err(|error| {
                tracing::warn!(%error, "failed to open a trace export credential");
                ExportError::Credential
            })?;
        opened
            .iter()
            .map(|(name, value)| {
                let name =
                    HeaderName::from_bytes(name.as_bytes()).map_err(|_| ExportError::Credential)?;
                Ok((name, secret_value(value)?))
            })
            .collect()
    }

    async fn post(&self, url: &Url, auth: HeaderMap, body: Vec<u8>) -> Result<(), ExportError> {
        // IP literals skip the resolver, so they are checked here.
        let client = match self.policy.scope_for_url(url) {
            Ok(AddressScope::Public) => &self.public,
            Ok(AddressScope::PrivateAllowed) => &self.private,
            Err(
                EgressResolveError::Blocked
                | EgressResolveError::InvalidHost
                | EgressResolveError::Dns(_)
                | EgressResolveError::Timeout,
            ) => return Err(ExportError::Blocked),
        };
        let response = client
            .post(url.clone())
            .headers(auth)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(body)
            .send()
            .await
            .map_err(|error| {
                // The stored category never carries the address.
                tracing::warn!(%error, "trace export request failed");
                match egress_error(&error) {
                    Some(&EgressResolveError::Blocked) => ExportError::Blocked,
                    Some(&EgressResolveError::Timeout) => ExportError::Timeout,
                    _ if error.is_timeout() => ExportError::Timeout,
                    _ => ExportError::Connect,
                }
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(ExportError::Status(status.as_u16()));
        }
        let reply = read_body_capped(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| ExportError::Internal)?;
        let rejected = ExportTraceServiceResponse::decode(reply.as_slice())
            .ok()
            .and_then(|reply| reply.partial_success)
            .is_some_and(|partial| partial.rejected_spans > 0);
        if rejected {
            return Err(ExportError::Rejected);
        }
        Ok(())
    }
}

#[async_trait]
impl TraceExporter for OtlpExporter {
    async fn export(&self, target: &ExportTarget, batch: &ExportBatch) -> Result<(), ExportError> {
        let url = traces_url(&target.endpoint)?;
        let mut rejected = false;
        let supplied = match &target.auth {
            StoredAuth::SignedToken { .. } => None,
            StoredAuth::Static(boxed) => Some(self.supplied_headers(target, boxed)?),
        };
        for body in encode_batch(batch) {
            let auth = match (&target.auth, &supplied) {
                (StoredAuth::SignedToken { issuer }, _) => {
                    let token = self.signer.token(target, issuer, Utc::now()).await?;
                    let bearer = secret_value(&format!("Bearer {token}"))?;
                    HeaderMap::from_iter([(AUTHORIZATION, bearer)])
                }
                (StoredAuth::Static(_), Some(headers)) => headers.clone(),
                (StoredAuth::Static(_), None) => return Err(ExportError::Credential),
            };
            match self.post(&url, auth, body).await {
                Err(ExportError::Rejected) => rejected = true,
                result => result?,
            }
        }
        // The OTLP spec forbids retrying a partial success: report it once
        // after every body has been sent exactly once, and let the loop
        // settle the row instead of resending the accepted spans.
        if rejected {
            return Err(ExportError::Rejected);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use factory_core::egress::parse_egress_allowlist;
    use factory_core::error::RunStoreError;
    use factory_core::ids::TraceDestinationId;
    use factory_core::llm_crypto::{SecretEncryption, generate_keypair};
    use factory_core::trace::{AuthHeaders, ExportTarget, StoredAuth};
    use factory_core::trace::{ExportError, TraceSigningKey, TraceSigningKeyStore};
    use reqwest::header::HeaderMap;
    use secrecy::{ExposeSecret as _, SecretString};
    use url::Url;

    use super::{OtlpConfig, OtlpExporter, SecretDecryptionRing, traces_url};

    struct NoKeys;

    #[async_trait]
    impl TraceSigningKeyStore for NoKeys {
        async fn publish_signing_key(
            &self,
            _key: &TraceSigningKey,
            _expires_at: DateTime<Utc>,
        ) -> Result<(), RunStoreError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn loopback_metadata_private_and_plaintext_receivers_are_never_reached()
    -> Result<(), Box<dyn std::error::Error>> {
        // Allowing loopback and metadata changes nothing: they stay blocked.
        let private_allowlist = parse_egress_allowlist("127.0.0.1:4318,169.254.169.254:443")?;
        let exporter = OtlpExporter::new(
            OtlpConfig {
                private_allowlist,
                ca_cert_pem: None,
                secrets: None,
            },
            Arc::new(NoKeys),
        )?;
        for url in [
            "https://127.0.0.1:4318/v1/traces",
            "https://[::1]:4318/v1/traces",
            "https://169.254.169.254/v1/traces",
            "https://10.0.0.1/v1/traces",
        ] {
            let sent = exporter
                .post(&Url::parse(url)?, HeaderMap::new(), Vec::new())
                .await;
            assert_eq!(sent, Err(ExportError::Blocked), "{url}");
        }
        let plaintext = Url::parse("http://93.184.216.34/v1/traces")?;
        let sent = exporter
            .post(&plaintext, HeaderMap::new(), Vec::new())
            .await;
        assert_eq!(sent, Err(ExportError::Connect));
        Ok(())
    }

    #[tokio::test]
    async fn a_hostname_resolving_to_a_refused_address_is_blocked_not_connect()
    -> Result<(), Box<dyn std::error::Error>> {
        let exporter = OtlpExporter::new(OtlpConfig::default(), Arc::new(NoKeys))?;
        // `localhost` resolves to a loopback address: the pinned resolver
        // refuses it, and the refusal must survive as `Blocked` (pointing
        // at the private allowlist), not flatten to `Connect`.
        let url = Url::parse("https://localhost:4318/v1/traces")?;
        let sent = exporter.post(&url, HeaderMap::new(), Vec::new()).await;
        assert_eq!(sent, Err(ExportError::Blocked));
        Ok(())
    }

    #[test]
    fn supplied_headers_are_opened_marked_sensitive_and_need_a_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let (public, private) = generate_keypair();
        let sealer = SecretEncryption::from_base64("v1", &public)?;
        let mut ring = SecretDecryptionRing::new();
        ring.insert_base64("v1", private.expose_secret())?;
        let target = ExportTarget {
            id: TraceDestinationId::new(),
            tenant_id: uuid::Uuid::new_v4(),
            endpoint: "https://otel.example.com/".to_owned(),
            auth: StoredAuth::SignedToken {
                issuer: String::new(),
            },
            capture_content: false,
        };
        let supplied = BTreeMap::from([("x-api-key".to_owned(), SecretString::from("k-1"))]);
        let boxed = AuthHeaders::headers(&supplied)?.seal(
            &sealer,
            target.tenant_id,
            target.id,
            &target.endpoint,
        )?;
        let with_ring = OtlpExporter::new(
            OtlpConfig {
                secrets: Some(Arc::new(ring)),
                ..OtlpConfig::default()
            },
            Arc::new(NoKeys),
        )?;
        let headers = with_ring.supplied_headers(&target, &boxed)?;
        assert_eq!(headers["x-api-key"], "k-1");
        assert!(headers["x-api-key"].is_sensitive());

        let without = OtlpExporter::new(OtlpConfig::default(), Arc::new(NoKeys))?;
        let refused = without.supplied_headers(&target, &boxed);
        assert_eq!(refused.map(|_| ()), Err(ExportError::Credential));
        Ok(())
    }

    #[test]
    fn the_traces_path_is_added_once() {
        for (endpoint, url) in [
            ("https://c.example.com", "https://c.example.com/v1/traces"),
            ("https://c.example.com/", "https://c.example.com/v1/traces"),
            (
                "https://c.example.com:4318/otlp/",
                "https://c.example.com:4318/otlp/v1/traces",
            ),
            (
                "https://c.example.com/v1/traces",
                "https://c.example.com/v1/traces",
            ),
        ] {
            assert_eq!(traces_url(endpoint).map(String::from), Ok(url.to_owned()));
        }
    }
}
