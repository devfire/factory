//! Connecting a GitHub App installation to a tenant. The browser callback
//! lives in `factory-web`; both halves of the flow live here.

use factory_core::error::RepositoryStoreError;
use factory_core::forge::{ForgeConnectApi, ForgeError};
use factory_core::identity::AuthContext;
use factory_core::repository::{ForgeConnectRequest, ForgeConnection};
use secrecy::ExposeSecret;
use std::sync::Arc;

use crate::ApiState;
use crate::auth::hash_session_token;
use crate::dto::ForgeAuthorizationResponse;
use crate::error::ApiError;
use crate::pkce::Pkce;

const CONNECT_TTL_SECS: i64 = 600;

/// The deployment's GitHub App, or `503` when none is configured.
pub(crate) fn connect_api(state: &ApiState) -> Result<&Arc<dyn ForgeConnectApi>, ApiError> {
    state.forge.as_ref().ok_or_else(|| {
        ApiError::service_unavailable("this deployment has no GitHub App configured")
    })
}

/// Starts a connect, remembering who asked.
///
/// # Errors
///
/// `403` for non-admins, `503` without a configured App.
pub async fn start(
    state: &ApiState,
    auth: &AuthContext,
) -> Result<ForgeAuthorizationResponse, ApiError> {
    let forge = connect_api(state)?;
    let pkce = Pkce::generate();
    let now = state.clock.now();
    let expires_at = now
        .checked_add_signed(chrono::Duration::seconds(CONNECT_TTL_SECS))
        .ok_or_else(|| ApiError::internal("expiry out of range"))?;
    state
        .repository_store
        .create_connect_request(
            auth,
            &ForgeConnectRequest {
                state_sha256: pkce.state_sha256,
                code_verifier: pkce.verifier,
                tenant_id: auth.tenant_id,
                user_id: auth.user_id,
                expires_at,
                created_at: now,
            },
        )
        .await?;
    Ok(ForgeAuthorizationResponse {
        authorize_url: forge
            .authorize_url(&pkce.state, &pkce.challenge)
            .to_string(),
        install_url: forge.install_url().to_string(),
        expires_at,
    })
}

/// Finishes a connect: connects every installation the person administers and
/// returns the tenant's connections for them, including ones it already had.
/// `auth` must be the browser session of the user and tenant that started it,
/// so a link sent to someone else connects nothing.
///
/// # Errors
///
/// `400` for an unknown or expired state, `403` without admin rights in
/// Factory or on any installed account, `409` if every installation is
/// connected to another tenant, `422` if the App is installed nowhere.
pub async fn complete(
    state: &ApiState,
    auth: &AuthContext,
    code: &str,
    oauth_state: &str,
) -> Result<Vec<ForgeConnection>, ApiError> {
    let forge = connect_api(state)?;
    let now = state.clock.now();
    let request = state
        .repository_store
        .consume_connect_request(auth, &hash_session_token(oauth_state), now)
        .await?
        .ok_or_else(|| {
            ApiError::bad_request("this connect link is unknown, expired, or not yours")
        })?;
    let installations = forge
        .verify_installations(code, request.code_verifier.expose_secret())
        .await?;
    let existing = state.repository_store.list_connections(auth).await?;
    let mut connections = Vec::new();
    let mut taken = None;
    for installation in &installations {
        if let Some(connection) = existing
            .iter()
            .find(|c| c.host == forge.host() && c.installation_id == installation.installation_id)
        {
            connections.push(connection.clone());
            continue;
        }
        match state
            .repository_store
            .insert_connection(auth, forge.host(), installation, now)
            .await
        {
            Ok(connection) => connections.push(connection),
            // Another tenant holds this one; the rest can still be connected.
            Err(err @ RepositoryStoreError::RepositoryConflict { .. }) => taken = Some(err),
            Err(err) => return Err(err.into()),
        }
    }
    match taken {
        Some(err) if connections.is_empty() => Err(err.into()),
        _ => Ok(connections),
    }
}

impl From<ForgeError> for ApiError {
    fn from(err: ForgeError) -> Self {
        let detail = err.to_string();
        match err {
            ForgeError::NotInstalled
            | ForgeError::RepositoryNotAccessible
            | ForgeError::RefNotFound
            // `Rejected` is a 422 whose bounded reason GitHub stated, so
            // it is client-visible like the invalid-input variants. It
            // previously fell into the wildcard and became a 500.
            | ForgeError::Rejected(_)
            | ForgeError::InvalidBranch
            | ForgeError::InvalidTitle
            | ForgeError::InvalidBody => Self::unprocessable(detail),
            ForgeError::NotAdministrator => Self::forbidden(detail),
            ForgeError::Authorization => Self::bad_request(detail),
            ForgeError::AccessRevoked => Self::conflict(
                "urn:factory:error:forge-access-revoked",
                "Forge Access Revoked",
                detail,
            ),
            ForgeError::Api => Self::service_unavailable(detail),
            ForgeError::UnexpectedResponse | ForgeError::Configuration(_) => {
                tracing::error!(error = %detail, "forge error");
                Self::internal("an internal forge error occurred")
            }
        }
    }
}
