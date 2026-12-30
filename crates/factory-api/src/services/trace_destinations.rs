//! Trace export destinations and the keys their receivers verify tokens with.

use axum::http::StatusCode;
use factory_core::trace::TraceDestinationError;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use factory_core::identity::AuthContext;
use factory_core::ids::TraceDestinationId;
use factory_core::ports::Clock;
use factory_core::trace::{
    MAX_DESTINATION_NAME_CHARS, NewTraceDestination, OtlpEndpoint, TraceDestination,
    TraceDestinationPatch, TraceDestinationStore, TraceSigningKey,
};

use crate::error::ApiError;

/// Most keys the key endpoint publishes: two per worker stay unexpired.
const MAX_PUBLISHED_KEYS: u32 = 256;
const ADMIN_ACTION: &str = "changing trace destinations";

/// What a new destination is created from.
pub struct CreateDestination {
    pub name: String,
    pub endpoint: String,
    pub capture_content: bool,
    pub enabled: bool,
}

#[derive(Clone)]
pub struct TraceDestinationService {
    destinations: Arc<dyn TraceDestinationStore>,
    clock: Arc<dyn Clock>,
    /// The `iss` claim new destinations copy, without a trailing slash.
    issuer: Option<String>,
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
    ) -> Self {
        Self {
            destinations,
            clock,
            issuer: issuer.map(|issuer| issuer.trim_end_matches('/').to_owned()),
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

    /// `503` when the deployment has no issuer to sign with.
    pub async fn create(
        &self,
        auth: &AuthContext,
        request: CreateDestination,
    ) -> Result<TraceDestination, ApiError> {
        auth.require_admin(ADMIN_ACTION)?;
        let issuer = self.issuer()?.to_owned();
        let destination = NewTraceDestination {
            id: TraceDestinationId::new(),
            name: validate_name(&request.name)?,
            endpoint: OtlpEndpoint::parse(&request.endpoint)
                .map_err(|error| ApiError::unprocessable(error.to_string()))?,
            issuer,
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
        patch: TraceDestinationPatch,
    ) -> Result<TraceDestination, ApiError> {
        auth.require_admin(ADMIN_ACTION)?;
        self.get(auth, id).await?;
        let patch = TraceDestinationPatch {
            name: patch.name.as_deref().map(validate_name).transpose()?,
            ..patch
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
