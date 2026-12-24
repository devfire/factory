//! The one-time `state` and PKCE verifier/challenge pair of an outbound
//! OAuth authorization.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use factory_core::ids::Sha256Hex;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

use crate::auth::hash_session_token;
use crate::auth_service::mint_session_id;

/// Freshly minted values for one authorization. Only `state_sha256` and
/// `verifier` are persisted.
pub struct Pkce {
    pub state: String,
    pub state_sha256: Sha256Hex,
    pub verifier: SecretString,
    /// `S256` challenge of `verifier`.
    pub challenge: String,
}

impl Pkce {
    #[must_use]
    pub fn generate() -> Self {
        let state = mint_session_id();
        let verifier = SecretString::from(mint_session_id());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose_secret().as_bytes()));
        let state_sha256 = hash_session_token(&state);
        Self {
            state,
            state_sha256,
            verifier,
            challenge,
        }
    }
}
