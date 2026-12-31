//! Trace export destinations and the keys their receivers verify tokens with.

use axum::http::StatusCode;
use factory_core::trace::TraceDestinationError;
use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use factory_core::identity::AuthContext;
use factory_core::ids::TraceDestinationId;
use factory_core::llm_crypto::SecretEncryption;
use factory_core::ports::Clock;
use factory_core::trace::{
    AuthHeaders, MAX_DESTINATION_NAME_CHARS, NewTraceDestination, OtlpEndpoint, StoredAuth,
    TraceDestination, TraceDestinationPatch, TraceDestinationStore, TraceSigningKey,
};
use secrecy::SecretString;

use crate::error::ApiError;

/// Most keys the key endpoint publishes: two per worker stay unexpired.
const MAX_PUBLISHED_KEYS: u32 = 256;
const ADMIN_ACTION: &str = "changing trace destinations";

/// How the caller wants export requests to authenticate.
pub enum AuthInput {
    /// A short-lived token Factory signs; the receiver verifies it.
    SignedToken,
    Basic {
        username: String,
        password: SecretString,
        headers: BTreeMap<String, SecretString>,
    },
    Headers {
        headers: BTreeMap<String, SecretString>,
    },
}

/// What a new destination is created from.
pub struct CreateDestination {
    pub auth: AuthInput,
    pub name: String,
    pub endpoint: String,
    pub capture_content: bool,
    pub enabled: bool,
}

/// Changes to a destination.
#[derive(Default)]
pub struct UpdateDestination {
    pub name: Option<String>,
    pub capture_content: Option<bool>,
    pub enabled: Option<bool>,
    /// Replaces how requests authenticate.
    pub auth: Option<AuthInput>,
}

#[derive(Clone)]
pub struct TraceDestinationService {
    destinations: Arc<dyn TraceDestinationStore>,
    clock: Arc<dyn Clock>,
    /// The `iss` claim new destinations copy, without a trailing slash.
    issuer: Option<String>,
    /// Seals supplied credentials; `None` refuses them.
    sealer: Option<SecretEncryption>,
}

fn validate_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_DESTINATION_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::unprocessable(format!(
            "name must be 1 to {MAX_DESTINATION_NAME_CHARS} characters without control characters"
        )));
    }
    Ok(name.to_owned())
}

impl TraceDestinationService {
    #[must_use]
    pub fn new(
        destinations: Arc<dyn TraceDestinationStore>,
        clock: Arc<dyn Clock>,
        issuer: Option<String>,
        sealer: Option<SecretEncryption>,
    ) -> Self {
        Self {
            destinations,
            clock,
            issuer: issuer.map(|issuer| issuer.trim_end_matches('/').to_owned()),
            sealer,
        }
    }

    pub async fn list(&self, auth: &AuthContext) -> Result<Vec<TraceDestination>, ApiError> {
        Ok(self.destinations.list_trace_destinations(auth).await?)
    }

    pub async fn get(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
    ) -> Result<TraceDestination, ApiError> {
        Ok(self.destinations.get_trace_destination(auth, id).await?)
    }

    /// Whether supplied credentials can be stored.
    #[must_use]
    pub const fn accepts_credentials(&self) -> bool {
        self.sealer.is_some()
    }

    fn stored_auth(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
        endpoint: &str,
        input: AuthInput,
    ) -> Result<StoredAuth, ApiError> {
        let headers = match input {
            AuthInput::SignedToken => {
                return Ok(StoredAuth::SignedToken {
                    issuer: self.issuer()?.to_owned(),
                });
            }
            AuthInput::Basic {
                username,
                password,
                headers,
            } => AuthHeaders::basic(&username, &password, &headers),
            AuthInput::Headers { headers } => AuthHeaders::headers(&headers),
        }
        .map_err(|error| ApiError::unprocessable(error.to_string()))?;
        let sealer = self.sealer.as_ref().ok_or_else(|| {
            ApiError::service_unavailable(
                "export credentials cannot be stored: set FACTORY_SECRET_ENCRYPTION_PUBKEY \
                 and FACTORY_SECRET_ENCRYPTION_KEY_ID on the server",
            )
        })?;
        let boxed = headers
            .seal(sealer, auth.tenant_id, id, endpoint)
            .map_err(|error| {
                tracing::error!(%error, "failed to seal a trace export credential");
                ApiError::internal("failed to seal the credential")
            })?;
        Ok(StoredAuth::Static(boxed))
    }

    /// `503` when the deployment has no issuer to sign with, or no key to
    /// seal a credential with.
    pub async fn create(
        &self,
        auth: &AuthContext,
        request: CreateDestination,
    ) -> Result<TraceDestination, ApiError> {
        auth.require_admin(ADMIN_ACTION)?;
        let id = TraceDestinationId::new();
        let name = validate_name(&request.name)?;
        let endpoint = OtlpEndpoint::parse(&request.endpoint)
            .map_err(|error| ApiError::unprocessable(error.to_string()))?;
        let stored = self.stored_auth(auth, id, endpoint.as_str(), request.auth)?;
        let destination = NewTraceDestination {
            id,
            name,
            endpoint,
            auth: stored,
            capture_content: request.capture_content,
            enabled: request.enabled,
        };
        Ok(self
            .destinations
            .create_trace_destination(auth, destination, self.clock.now())
            .await?)
    }

    pub async fn update(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
        update: UpdateDestination,
    ) -> Result<TraceDestination, ApiError> {
        auth.require_admin(ADMIN_ACTION)?;
        let current = self.get(auth, id).await?;
        let patch = TraceDestinationPatch {
            name: update.name.as_deref().map(validate_name).transpose()?,
            capture_content: update.capture_content,
            enabled: update.enabled,
            auth: update
                .auth
                .map(|input| self.stored_auth(auth, id, &current.endpoint, input))
                .transpose()?,
        };
        Ok(self
            .destinations
            .update_trace_destination(auth, id, patch, self.clock.now())
            .await?)
    }

    pub async fn delete(&self, auth: &AuthContext, id: TraceDestinationId) -> Result<(), ApiError> {
        auth.require_admin(ADMIN_ACTION)?;
        Ok(self.destinations.delete_trace_destination(auth, id).await?)
    }

    /// Queues the dead letters again and returns how many.
    pub async fn requeue(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
    ) -> Result<u64, ApiError> {
        auth.require_admin(ADMIN_ACTION)?;
        Ok(self
            .destinations
            .requeue_trace_exports(auth, id, self.clock.now())
            .await?)
    }

    /// The issuer, or `503` without one.
    pub fn issuer(&self) -> Result<&str, ApiError> {
        self.issuer.as_deref().ok_or_else(|| {
            ApiError::service_unavailable(
                "trace export is not configured: set FACTORY_OIDC_ISSUER or \
                 FACTORY_PUBLIC_BASE_URL on the server",
            )
        })
    }

    /// Public keys that verify unexpired tokens. Read on every call.
    pub async fn signing_keys(&self) -> Result<Vec<TraceSigningKey>, ApiError> {
        Ok(self
            .destinations
            .trace_signing_keys(self.clock.now(), MAX_PUBLISHED_KEYS)
            .await?)
    }
}

/// `x` of an Ed25519 JSON Web Key.
#[must_use]
pub fn jwk_x(key: &TraceSigningKey) -> String {
    URL_SAFE_NO_PAD.encode(&key.public_key)
}

impl From<TraceDestinationError> for ApiError {
    fn from(err: TraceDestinationError) -> Self {
        let detail = err.to_string();
        match err {
            TraceDestinationError::NotFound => Self::not_found(detail),
            TraceDestinationError::Forbidden => Self::forbidden(detail),
            TraceDestinationError::NameTaken | TraceDestinationError::TooMany => Self::new(
                StatusCode::CONFLICT,
                "urn:factory:error:conflict",
                "Conflict",
                detail,
            ),
            TraceDestinationError::Store(err) => err.into(),
        }
    }
}
