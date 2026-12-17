use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::error::{ApiError, RequestId};

const MAX_PRINCIPAL_LEN: usize = 64;
const MIN_TOKEN_LEN: usize = 24;

/// Authenticated caller identity derived from a Bearer API key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal(String);

impl Principal {
    /// Parses a principal identifier.
    ///
    /// # Errors
    ///
    /// Returns [`AuthConfigError::InvalidPrincipal`] if the trimmed value is empty, longer than
    /// 64 characters, or contains characters other than ASCII alphanumerics, `-`, `_`, or `.`.
    pub fn parse(raw: &str) -> Result<Self, AuthConfigError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_PRINCIPAL_LEN {
            return Err(AuthConfigError::InvalidPrincipal {
                principal: trimmed.to_owned(),
            });
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AuthConfigError::InvalidPrincipal {
                principal: trimmed.to_owned(),
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors encountered when loading API key configuration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthConfigError {
    #[error("no API keys configured; refusing to start fail-open")]
    EmptyKeyStore,
    #[error("malformed API key entry (expected `principal:token`)")]
    MalformedEntry,
    #[error("invalid principal `{principal}` (must be 1..=64 ASCII alphanumeric/._- chars)")]
    InvalidPrincipal { principal: String },
    #[error("API token for principal `{principal}` is too short (minimum {min} bytes)")]
    TokenTooShort { principal: String, min: usize },
    #[error(
        "duplicate API token for principal `{principal}` (token already assigned to another principal)"
    )]
    DuplicateToken { principal: String },
}

struct ApiKeyEntry {
    principal: Principal,
    token_sha256: [u8; 32],
}

struct SessionRecord {
    principal: Principal,
    expires_at: Instant,
}

/// Fail-closed store of SHA-256 hashed Bearer API keys with constant-time verification.
///
/// Also owns opaque UI sessions: the `factory_session` cookie carries only
/// a random session ID, never the API key. Sessions expire server-side and
/// can be revoked at logout.
pub struct ApiKeyStore {
    entries: Vec<ApiKeyEntry>,
    sessions: Mutex<HashMap<String, SessionRecord>>,
}

impl fmt::Debug for ApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let session_count = self.sessions.lock().map(|s| s.len()).unwrap_or(0);
        f.debug_struct("ApiKeyStore")
            .field("key_count", &self.entries.len())
            .field("session_count", &session_count)
            .finish()
    }
}

impl ApiKeyStore {
    /// Parses a comma-separated `principal:token` specification and hashes tokens immediately.
    ///
    /// Fails closed if the spec is empty or any entry is malformed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthConfigError::EmptyKeyStore`] if no non-empty entries are present,
    /// [`AuthConfigError::MalformedEntry`] if an entry lacks the `principal:token` separator,
    /// [`AuthConfigError::InvalidPrincipal`] if a principal fails [`Principal::parse`], or
    /// [`AuthConfigError::TokenTooShort`] if a token is shorter than the minimum length.
    pub fn from_spec(spec: &SecretString) -> Result<Self, AuthConfigError> {
        let mut entries: Vec<ApiKeyEntry> = Vec::new();
        for raw_entry in spec.expose_secret().split(',') {
            let trimmed = raw_entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((raw_principal, raw_token)) = trimmed.split_once(':') else {
                return Err(AuthConfigError::MalformedEntry);
            };
            let principal = Principal::parse(raw_principal)?;
            let token = raw_token.trim();
            if token.len() < MIN_TOKEN_LEN {
                return Err(AuthConfigError::TokenTooShort {
                    principal: principal.0,
                    min: MIN_TOKEN_LEN,
                });
            }
            let digest = sha256_bytes(token.as_bytes());
            if entries.iter().any(|e| e.token_sha256 == digest) {
                return Err(AuthConfigError::DuplicateToken {
                    principal: principal.0,
                });
            }
            entries.push(ApiKeyEntry {
                principal,
                token_sha256: digest,
            });
        }
        if entries.is_empty() {
            return Err(AuthConfigError::EmptyKeyStore);
        }
        Ok(Self {
            entries,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Authenticates a Bearer token in constant time across all configured keys.
    #[must_use]
    pub fn authenticate(&self, bearer_token: &str) -> Option<Principal> {
        let candidate = sha256_bytes(bearer_token.as_bytes());
        let mut matched: Option<&Principal> = None;
        for entry in &self.entries {
            let eq = entry.token_sha256.ct_eq(&candidate);
            if bool::from(eq) {
                matched = Some(&entry.principal);
            }
        }
        matched.cloned()
    }

    /// Mints an opaque session ID for an authenticated Bearer key.
    ///
    /// The ID is a fresh random UUID; the API key itself never leaves the
    /// server. Returns `None` if the key is invalid or the TTL overflows.
    pub fn create_session(&self, bearer_token: &str, ttl: Duration) -> Option<String> {
        let principal = self.authenticate(bearer_token)?;
        let expires_at = Instant::now().checked_add(ttl)?;
        let mut sessions = self.sessions.lock().ok()?;
        let now = Instant::now();
        sessions.retain(|_, record| record.expires_at > now);
        let session_id = uuid::Uuid::new_v4().to_string();
        sessions.insert(
            session_id.clone(),
            SessionRecord {
                principal,
                expires_at,
            },
        );
        Some(session_id)
    }

    /// Resolves an opaque session ID to its principal.
    ///
    /// Expired sessions are removed and return `None`. A poisoned lock
    /// fails closed (`None`).
    #[must_use]
    pub fn resolve_session(&self, session_id: &str) -> Option<Principal> {
        let mut sessions = self.sessions.lock().ok()?;
        let record = sessions.get(session_id)?;
        if record.expires_at <= Instant::now() {
            sessions.remove(session_id);
            return None;
        }
        Some(record.principal.clone())
    }

    /// Revokes a session so the ID stops authenticating. No-op if unknown.
    pub fn revoke_session(&self, session_id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(session_id);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// Axum middleware enforcing `Authorization: Bearer <token>` and injecting [`Principal`].
pub async fn require_bearer_auth(
    State(keys): State<Arc<ApiKeyStore>>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = req.extensions().get::<RequestId>().map(|r| r.0.clone());

    let Some(auth_header) = req.headers().get(header::AUTHORIZATION) else {
        return ApiError::unauthorized("missing Authorization header")
            .with_request_id(request_id)
            .into_response();
    };

    let Ok(auth_str) = auth_header.to_str() else {
        return ApiError::unauthorized("invalid Authorization header encoding")
            .with_request_id(request_id)
            .into_response();
    };

    let Some(token) = auth_str
        .strip_prefix("Bearer ")
        .or_else(|| auth_str.strip_prefix("bearer "))
    else {
        return ApiError::unauthorized("expected `Authorization: Bearer <token>`")
            .with_request_id(request_id)
            .into_response();
    };

    let token = token.trim();
    if token.is_empty() {
        return ApiError::unauthorized("empty bearer token")
            .with_request_id(request_id)
            .into_response();
    }

    let Some(principal) = keys.authenticate(token) else {
        return ApiError::unauthorized("invalid API key")
            .with_request_id(request_id)
            .into_response();
    };

    req.extensions_mut().insert(principal);
    next.run(req).await
}
