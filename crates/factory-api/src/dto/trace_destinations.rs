//! Wire shapes of trace export destinations and the public key endpoints.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use factory_core::trace::{
    DestinationAuth, StaticAuthKind, TraceDestination, destination_audience,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// How export requests authenticate. Values are write-only: they are stored
/// encrypted and never returned.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TraceAuthRequest {
    /// A short-lived token Factory signs; the receiver verifies it.
    SignedToken,
    /// HTTP Basic, such as a Langfuse public key and secret key.
    Basic {
        username: String,
        #[schema(write_only)]
        password: String,
        /// Further headers sent with each request.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
    /// Fixed headers, such as an API key.
    Headers {
        #[schema(write_only)]
        headers: BTreeMap<String, String>,
    },
}

/// Names the mode only, so a credential cannot reach a log.
impl std::fmt::Debug for TraceAuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SignedToken => "SignedToken",
            Self::Basic { .. } => "Basic(..)",
            Self::Headers { .. } => "Headers(..)",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceAuthTypeDto {
    SignedToken,
    Basic,
    Headers,
}

/// A new destination. Its endpoint cannot be changed later.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateTraceDestinationRequest {
    #[schema(min_length = 1, max_length = 64)]
    pub name: String,
    /// Base `https` URL of an OTLP/HTTP receiver.
    #[schema(max_length = 2048)]
    pub endpoint: String,
    /// Defaults to a signed token.
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = TraceAuthRequest)]
    pub auth: Option<TraceAuthRequest>,
    /// Also send messages and tool input and output, redacted.
    #[serde(default)]
    pub capture_content: bool,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

const fn enabled_by_default() -> bool {
    true
}

/// Changes to a destination. To move one, create another and delete this one.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateTraceDestinationRequest {
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = String, min_length = 1, max_length = 64)]
    pub name: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = bool)]
    pub capture_content: Option<bool>,
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = bool)]
    pub enabled: Option<bool>,
    /// Replaces how requests authenticate, and any stored credential.
    #[serde(
        default,
        deserialize_with = "super::non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = TraceAuthRequest)]
    pub auth: Option<TraceAuthRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceDestinationResponse {
    pub id: Uuid,
    pub name: String,
    pub endpoint: String,
    pub auth_type: TraceAuthTypeDto,
    /// Names of the headers sent with a stored credential.
    pub header_names: Vec<String>,
    /// The `iss` claim of signed tokens; null for a stored credential.
    pub issuer: Option<String>,
    /// The `aud` claim the receiver must require of signed tokens.
    pub audience: Option<String>,
    pub capture_content: bool,
    pub enabled: bool,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    /// A status code or category of the last failure.
    pub last_error: Option<String>,
    /// Exports given up on until requeued.
    pub dead_letters: u64,
    /// OpenTelemetry Collector configuration that accepts signed tokens.
    pub collector_config: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A Collector that checks Factory's tokens and forwards to Langfuse, for
/// those who keep the Langfuse key out of Factory.
fn collector_config(issuer: &str, audience: &str) -> String {
    format!(
        "# OpenTelemetry Collector (contrib) v0.166.0 or later\n\
         extensions:\n\
         \x20 oidc:\n\
         \x20   providers:\n\
         \x20     - issuer_url: {issuer}\n\
         \x20       audience: {audience}\n\
         \x20       jwks_url: {issuer}/.well-known/jwks.json\n\
         receivers:\n\
         \x20 otlp:\n\
         \x20   protocols:\n\
         \x20     http:\n\
         \x20       endpoint: 0.0.0.0:4318\n\
         \x20       tls:\n\
         \x20         cert_file: /etc/otelcol/tls.crt\n\
         \x20         key_file: /etc/otelcol/tls.key\n\
         \x20       auth:\n\
         \x20         authenticator: oidc\n\
         exporters:\n\
         \x20 otlphttp/langfuse:\n\
         \x20   endpoint: https://cloud.langfuse.com/api/public/otel\n\
         \x20   headers:\n\
         \x20     # base64 of \"public-key:secret-key\"\n\
         \x20     Authorization: \"Basic ${{env:LANGFUSE_AUTH}}\"\n\
         service:\n\
         \x20 extensions: [oidc]\n\
         \x20 pipelines:\n\
         \x20   traces:\n\
         \x20     receivers: [otlp]\n\
         \x20     exporters: [otlphttp/langfuse]\n"
    )
}

impl From<TraceDestination> for TraceDestinationResponse {
    fn from(destination: TraceDestination) -> Self {
        let (auth_type, header_names, issuer) = match destination.auth {
            DestinationAuth::SignedToken { issuer } => {
                (TraceAuthTypeDto::SignedToken, Vec::new(), Some(issuer))
            }
            DestinationAuth::Static { kind, header_names } => {
                let auth_type = match kind {
                    StaticAuthKind::Basic => TraceAuthTypeDto::Basic,
                    StaticAuthKind::Headers => TraceAuthTypeDto::Headers,
                };
                (auth_type, header_names, None)
            }
        };
        let audience = issuer
            .as_ref()
            .map(|_| destination_audience(destination.id));
        Self {
            id: destination.id.as_uuid(),
            collector_config: issuer
                .as_deref()
                .zip(audience.as_deref())
                .map(|(issuer, audience)| collector_config(issuer, audience)),
            auth_type,
            header_names,
            audience,
            issuer,
            name: destination.name,
            endpoint: destination.endpoint,
            capture_content: destination.capture_content,
            enabled: destination.enabled,
            last_success_at: destination.last_success_at,
            last_error_at: destination.last_error_at,
            last_error: destination.last_error,
            dead_letters: destination.dead_letters,
            created_at: destination.created_at,
            updated_at: destination.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceDestinationListResponse {
    pub trace_destinations: Vec<TraceDestinationResponse>,
}

impl From<Vec<TraceDestination>> for TraceDestinationListResponse {
    fn from(destinations: Vec<TraceDestination>) -> Self {
        Self {
            trace_destinations: destinations.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RequeueTraceExportsResponse {
    pub requeued: u64,
}

/// One Ed25519 public key as a JSON Web Key.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JsonWebKey {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub kid: String,
    #[serde(rename = "use")]
    pub usage: String,
    pub alg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JsonWebKeySet {
    pub keys: Vec<JsonWebKey>,
}

/// `OpenID` Connect discovery, only as much as token verification needs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub jwks_uri: String,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
}
