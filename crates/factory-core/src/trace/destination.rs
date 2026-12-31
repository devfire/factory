//! Where a tenant's traces are exported, and the tenant-scoped port that
//! manages those destinations.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use super::credential::{DestinationAuth, StoredAuth};
use crate::egress::is_always_blocked_ip;
use crate::error::SharedStoreError;
use crate::identity::AuthContext;
use crate::ids::TraceDestinationId;

pub const MAX_DESTINATION_NAME_CHARS: usize =
    factory_dsl::validate::MAX_TRACE_DESTINATION_NAME_CHARS;
pub const MAX_ENDPOINT_BYTES: usize = 2_048;
/// Most destinations one tenant holds, so one workflow can name them all.
pub const MAX_DESTINATIONS_PER_TENANT: usize = factory_dsl::validate::MAX_TRACE_DESTINATIONS;

/// Why a destination endpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    #[error("endpoint must be an absolute https URL")]
    NotHttps,
    #[error("endpoint must not carry credentials, a query or a fragment")]
    ExtraParts,
    #[error("endpoint address is not allowed")]
    BlockedAddress,
    #[error("endpoint is longer than {MAX_ENDPOINT_BYTES} bytes")]
    TooLong,
}

/// The base URL of an OTLP/HTTP receiver. Fixed for the life of a
/// destination, so a token is never valid at an address it moved away from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpEndpoint(url::Url);

impl OtlpEndpoint {
    /// # Errors
    /// Returns [`EndpointError`] unless `raw` is a plain `https` URL whose
    /// literal address, if it has one, may ever be dialed. Names and private
    /// addresses are checked again when the worker connects.
    pub fn parse(raw: &str) -> Result<Self, EndpointError> {
        if raw.len() > MAX_ENDPOINT_BYTES {
            return Err(EndpointError::TooLong);
        }
        let url = url::Url::parse(raw.trim()).map_err(|_| EndpointError::NotHttps)?;
        if url.scheme() != "https" {
            return Err(EndpointError::NotHttps);
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(EndpointError::ExtraParts);
        }
        let blocked = match url.host() {
            None => return Err(EndpointError::NotHttps),
            Some(url::Host::Ipv4(ip)) => is_always_blocked_ip(ip.into()),
            Some(url::Host::Ipv6(ip)) => is_always_blocked_ip(ip.into()),
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        };
        if blocked {
            return Err(EndpointError::BlockedAddress);
        }
        Ok(Self(url))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub const fn url(&self) -> &url::Url {
        &self.0
    }
}

/// The `aud` claim of tokens sent to one destination. Factory sets it, so a
/// token captured by one tenant's endpoint is useless at another's.
#[must_use]
pub fn destination_audience(id: TraceDestinationId) -> String {
    format!("urn:factory:trace-destination:{id}")
}

/// A destination and how its delivery is going.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceDestination {
    pub id: TraceDestinationId,
    pub name: String,
    pub endpoint: String,
    pub auth: DestinationAuth,
    pub capture_content: bool,
    pub enabled: bool,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    /// A status code or category, never response text or an address.
    pub last_error: Option<String>,
    /// Exports given up on until requeued.
    pub dead_letters: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewTraceDestination {
    pub id: TraceDestinationId,
    pub name: String,
    pub endpoint: OtlpEndpoint,
    pub auth: StoredAuth,
    pub capture_content: bool,
    pub enabled: bool,
}

/// Everything about a destination that may change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceDestinationPatch {
    pub capture_content: Option<bool>,
    pub enabled: Option<bool>,
    /// Replaces how requests authenticate.
    pub auth: Option<StoredAuth>,
}

/// A public key that verifies export tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSigningKey {
    pub kid: uuid::Uuid,
    /// Raw Ed25519 public key.
    pub public_key: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum TraceDestinationError {
    #[error("trace destination not found")]
    NotFound,
    #[error("changing trace destinations requires a tenant admin")]
    Forbidden,
    #[error("a trace destination with this name already exists")]
    NameTaken,
    #[error("a tenant holds at most {MAX_DESTINATIONS_PER_TENANT} trace destinations")]
    TooMany,
    #[error(
        "trace destination is named by saved workflows: {workflows}; publish revisions \
         without it or archive them first"
    )]
    InUse { workflows: String },
    #[error(transparent)]
    Store(#[from] SharedStoreError),
}

/// Tenant-scoped management. Every method that changes something fails closed
/// for member roles.
#[async_trait]
pub trait TraceDestinationStore: Send + Sync + 'static {
    async fn list_trace_destinations(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<TraceDestination>, TraceDestinationError>;

    async fn get_trace_destination(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
    ) -> Result<TraceDestination, TraceDestinationError>;

    async fn create_trace_destination(
        &self,
        auth: &AuthContext,
        destination: NewTraceDestination,
        now: DateTime<Utc>,
    ) -> Result<TraceDestination, TraceDestinationError>;

    async fn update_trace_destination(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
        patch: TraceDestinationPatch,
        now: DateTime<Utc>,
    ) -> Result<TraceDestination, TraceDestinationError>;

    async fn delete_trace_destination(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
    ) -> Result<(), TraceDestinationError>;

    /// Queues the dead letters of a destination again and returns how many.
    async fn requeue_trace_exports(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
        now: DateTime<Utc>,
    ) -> Result<u64, TraceDestinationError>;

    /// Unexpired public keys of the whole deployment, newest first. Public by
    /// design: it backs the unauthenticated key endpoint.
    async fn trace_signing_keys(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<TraceSigningKey>, TraceDestinationError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_endpoints_are_accepted() {
        for ok in [
            "https://otel.example.com",
            "https://otel.example.com:4318/otlp",
            "https://10.1.2.3:4318",
        ] {
            assert!(OtlpEndpoint::parse(ok).is_ok(), "{ok}");
        }
        for (bad, error) in [
            ("http://otel.example.com", EndpointError::NotHttps),
            ("otel.example.com:4318", EndpointError::NotHttps),
            ("https://key@otel.example.com", EndpointError::ExtraParts),
            (
                "https://otel.example.com/?token=x",
                EndpointError::ExtraParts,
            ),
            ("https://127.0.0.1:4318", EndpointError::BlockedAddress),
            ("https://[::1]:4318", EndpointError::BlockedAddress),
            ("https://169.254.169.254", EndpointError::BlockedAddress),
            ("https://localhost:4318", EndpointError::BlockedAddress),
        ] {
            assert_eq!(OtlpEndpoint::parse(bad), Err(error), "{bad}");
        }
    }
}
