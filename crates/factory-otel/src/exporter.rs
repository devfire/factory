//! Sends encoded batches to a Collector over pinned HTTPS.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use factory_core::egress::{AddressScope, EgressHost, EgressNetworkPolicy, EgressResolveError};
use factory_core::trace::{
    ExportBatch, ExportError, ExportTarget, TraceExporter, TraceSigningKeyStore,
};
use factory_egress::{ClientTimeouts, PinnedEgressResolver, outbound_client, read_body_capped};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse;
use prost::Message as _;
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
        })
    }

    async fn post(&self, url: &Url, token: &str, body: Vec<u8>) -> Result<(), ExportError> {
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
            .bearer_auth(token)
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
        for body in encode_batch(batch) {
            let token = self.signer.token(target, Utc::now()).await?;
            match self.post(&url, &token, body).await {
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
    use std::sync::Arc;

    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use factory_core::egress::parse_egress_allowlist;
    use factory_core::error::RunStoreError;
    use factory_core::trace::{ExportError, TraceSigningKey, TraceSigningKeyStore};
    use url::Url;

    use super::{OtlpConfig, OtlpExporter, traces_url};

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
            },
            Arc::new(NoKeys),
        )?;
        for url in [
            "https://127.0.0.1:4318/v1/traces",
            "https://[::1]:4318/v1/traces",
            "https://169.254.169.254/v1/traces",
            "https://10.0.0.1/v1/traces",
        ] {
            let sent = exporter.post(&Url::parse(url)?, "token", Vec::new()).await;
            assert_eq!(sent, Err(ExportError::Blocked), "{url}");
        }
        let plaintext = Url::parse("http://93.184.216.34/v1/traces")?;
        let sent = exporter.post(&plaintext, "token", Vec::new()).await;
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
        let sent = exporter.post(&url, "token", Vec::new()).await;
        assert_eq!(sent, Err(ExportError::Blocked));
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
