//! Interactive LLM provider login: connecting a new account or replacing an
//! existing connection's credential. The browser callback lives in
//! `factory-web`; both halves of the flow live here.
//!
//! The pending login belongs to the user and tenant that started it, and only
//! that browser session can finish it. A link sent to someone else therefore
//! connects nothing, and a callback URL sent back to the initiator's victim is
//! refused the same way.

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::llm_crypto::{SecretEncryption, canonical_aad};
use factory_core::llm_provider::{
    ConsumedLlmAuthRequest, LlmProviderEnrollment, LlmProviderKind, MintedCredential,
    NewLlmAuthRequest, NewLlmProviderConnection, ReloginSecret,
};
use secrecy::ExposeSecret;
use std::sync::Arc;
use url::Url;
use uuid::Uuid;

use crate::ApiState;
use crate::auth::hash_session_token;
use crate::dto::OAuthAuthorizationResponse;
use crate::error::ApiError;
use crate::pkce::Pkce;

const CONNECT_TTL_SECS: i64 = 600;

/// What a login is for.
#[derive(Debug, Clone, Copy)]
pub enum LoginTarget<'a> {
    /// A new connection of this provider kind.
    Connect { kind: &'a str },
    /// A new credential for this existing connection.
    Relogin { id: Uuid },
}

fn sealer(state: &ApiState) -> Result<&SecretEncryption, ApiError> {
    state.secret_sealer.as_ref().ok_or_else(|| {
        ApiError::service_unavailable(
            "LLM provider login is not configured (missing encryption public key)",
        )
    })
}

fn enrollment(state: &ApiState, kind: &str) -> Result<Arc<dyn LlmProviderEnrollment>, ApiError> {
    state
        .llm_enrollments
        .get(kind)
        .ok_or_else(|| ApiError::not_found(format!("unknown LLM provider kind `{kind}`")))
}

fn not_interactive(kind: &str) -> ApiError {
    ApiError::unprocessable(format!(
        "provider kind `{kind}` does not support interactive login"
    ))
}

/// Starts a provider login, remembering who asked. `origin` is where the
/// provider sends the browser back to; `next` is where the callback lands.
///
/// # Errors
///
/// `403` for non-admins, `404` for an unknown kind or connection, `422` for a
/// kind without interactive login, `503` without an encryption key.
pub async fn start(
    state: &ApiState,
    auth: &AuthContext,
    target: LoginTarget<'_>,
    origin: &Url,
    next: String,
) -> Result<OAuthAuthorizationResponse, ApiError> {
    auth.require_admin("connecting LLM providers")?;
    sealer(state)?;
    let (kind, relogin_provider_id) = match target {
        LoginTarget::Connect { kind } => (kind.to_owned(), None),
        LoginTarget::Relogin { id } => {
            let existing = state
                .llm_provider_store
                .get_connection(auth, id)
                .await?
                .ok_or(StoreError::LlmProviderNotFound(id))?;
            (existing.kind.as_str().to_owned(), Some(id))
        }
    };
    let enrollment = enrollment(state, &kind)?;
    let callback = origin
        .join(&format!("/auth/llm/{kind}/callback"))
        .map_err(|_| ApiError::bad_request("cannot determine the callback URL"))?;
    let key_label = format!("factory-{}", auth.tenant_slug)
        .chars()
        .take(64)
        .collect::<String>();
    let pkce = Pkce::generate();
    let authorize_url = enrollment
        .authorize_url(&callback, &pkce.state, &pkce.challenge, &key_label)
        .ok_or_else(|| not_interactive(&kind))?;
    let now = state.clock.now();
    let expires_at = now
        .checked_add_signed(chrono::Duration::seconds(CONNECT_TTL_SECS))
        .ok_or_else(|| ApiError::internal("expiry out of range"))?;
    state
        .llm_provider_store
        .create_llm_auth_request(&NewLlmAuthRequest {
            state_sha256: pkce.state_sha256,
            code_verifier: pkce.verifier,
            provider_kind: enrollment.kind(),
            tenant_id: auth.tenant_id,
            user_id: auth.user_id,
            relogin_provider_id,
            key_label: Some(key_label),
            next,
            expires_at,
            created_at: now,
        })
        .await?;
    Ok(OAuthAuthorizationResponse {
        authorize_url: authorize_url.into(),
        expires_at,
    })
}

/// Finishes a login and returns where to send the browser. `auth` must be the
/// browser session of the user and tenant that started it.
///
/// # Errors
///
/// `400` for an unknown, expired, used or someone else's state, `401` when the
/// provider refuses the code, `404` if the connection being renewed is gone.
pub async fn complete(
    state: &ApiState,
    auth: &AuthContext,
    kind: &str,
    code: &str,
    oauth_state: &str,
) -> Result<String, ApiError> {
    let sealer = sealer(state)?;
    let now = state.clock.now();
    let consumed = state
        .llm_provider_store
        .consume_llm_auth_request(auth, &hash_session_token(oauth_state), now)
        .await?
        .ok_or_else(|| {
            ApiError::bad_request("this connect link is unknown, expired, or not yours")
        })?;
    if consumed.provider_kind.as_str() != kind {
        return Err(ApiError::bad_request("provider kind mismatch"));
    }
    // No DB connection is held across the outbound exchange: the auth row
    // was consumed (and deleted) by the store call above.
    let minted = enrollment(state, kind)?
        .exchange(code, consumed.code_verifier.expose_secret())
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "llm provider exchange failed");
            ApiError::unauthorized("provider login failed")
        })?;
    persist(state, auth, sealer, &consumed, minted, now).await?;
    Ok(consumed.next)
}

/// Seals the minted credential under the row-bound AAD and persists it:
/// INSERT for a fresh connect (id generated here, before sealing), or an
/// UPDATE of the exact relogin target row.
async fn persist(
    state: &ApiState,
    auth: &AuthContext,
    sealer: &SecretEncryption,
    consumed: &ConsumedLlmAuthRequest,
    minted: MintedCredential,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let provider_expires_at = minted.provider_expires_at;
    let account_label = minted.account_label.clone();
    let connection_id = consumed.relogin_provider_id.unwrap_or_else(Uuid::new_v4);
    let aad = canonical_aad(
        consumed.tenant_id,
        connection_id,
        consumed.provider_kind.as_str(),
        sealer.key_id(),
    );
    let ciphertext = minted.into_sealed(sealer, &aad).map_err(|err| {
        tracing::error!(error = %err, "failed to seal llm credential");
        ApiError::internal("failed to save the provider connection")
    })?;
    let key_id = Some(sealer.key_id().to_owned());
    if consumed.relogin_provider_id.is_some() {
        state
            .llm_provider_store
            .update_connection_secret(
                auth,
                connection_id,
                &ReloginSecret {
                    secret_encrypted: Some(ciphertext),
                    key_id,
                    provider_expires_at,
                    account_label,
                },
                now,
            )
            .await?;
        return Ok(());
    }
    state
        .llm_provider_store
        .insert_connection(
            auth,
            &NewLlmProviderConnection {
                id: connection_id,
                kind: consumed.provider_kind.clone(),
                display_name: default_display_name(&consumed.provider_kind),
                key_label: consumed.key_label.clone(),
                account_label,
                config_json: serde_json::json!({}),
                secret_encrypted: Some(ciphertext),
                key_id,
                provider_expires_at,
            },
            now,
        )
        .await?;
    Ok(())
}

fn default_display_name(kind: &LlmProviderKind) -> String {
    match kind.as_str() {
        LlmProviderKind::OPENROUTER => "OpenRouter".to_owned(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + chars.as_str() + " connection"
                }
                None => "LLM provider".to_owned(),
            }
        }
    }
}
