//! Transport-free session and device-flow operations (RFC 8628), shared by the
//! `/auth/device/*` and `/v1/auth/*` handlers and the browser UI. No HTTP types:
//! callers authenticate the request and map [`AuthError`] to their own shape.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{
    DevicePoll, ExternalIdentity, IdentityStore, NewDeviceCode, NewSession, ProviderKind,
    ResolvedSession, SessionKind, TenantMembershipInfo,
};
use factory_core::ids::Sha256Hex;
use factory_core::local_auth;
use factory_core::ports::Clock;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::auth::hash_session_token;

/// Session lifetime: long enough for a working shift. Expiry is enforced
/// server-side via [`IdentityStore::resolve_session`] using the injected
/// [`Clock`]; a leaked session token stops working at expiry or on revocation.
pub const SESSION_MAX_AGE_SECS: u32 = 43_200; // 12h
/// Lifetime of a device/user code pair.
pub const DEVICE_CODE_TTL_SECS: i64 = 600;
/// Initial minimum interval between polls of one device code.
pub const DEVICE_CODE_INTERVAL_SECS: i64 = 5;

const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const USER_CODE_ATTEMPTS: usize = 5;

/// Mints a 64-hex-char opaque session ID from two `UUIDv4` values (244 bits of
/// OS CSPRNG entropy, no extra crate dependency).
#[must_use]
pub fn mint_session_id() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn mint_user_code() -> String {
    let digest = Sha256::digest(Uuid::new_v4().as_bytes());
    digest
        .iter()
        .take(8)
        .map(|b| {
            USER_CODE_ALPHABET
                .get(usize::from(*b) % USER_CODE_ALPHABET.len())
                .copied()
                .unwrap_or(b'Z') as char
        })
        .collect()
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid or expired session")]
    Unauthenticated,
    /// Unknown, or the user is not a member: the two are indistinguishable.
    #[error("tenant not found")]
    TenantNotFound,
    #[error("code unknown, expired, or already used")]
    InvalidUserCode,
    /// Unknown user, disabled account and wrong password are one answer.
    #[error("invalid username or password")]
    InvalidCredentials,
    #[error("session expiry out of range")]
    ExpiryOutOfRange,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

/// Checks `password` against the stored hash, or against a dummy hash when the
/// account does not exist so both cases take comparable time.
pub(crate) async fn verify_password_blocking(
    stored: Option<String>,
    password: SecretString,
) -> bool {
    let account_exists = stored.is_some();
    // Argon2 is deliberately expensive: keep it off the async executor.
    tokio::task::spawn_blocking(move || {
        let phc = stored
            .as_deref()
            .unwrap_or_else(|| local_auth::dummy_password_hash());
        local_auth::verify_password(password.expose_secret(), phc)
    })
    .await
    .unwrap_or(false)
        && account_exists
}

/// A freshly minted session; `token` is returned to its owner exactly once.
#[derive(Debug)]
pub struct IssuedSession {
    pub token: SecretString,
    pub expires_in: u32,
}

#[derive(Debug)]
pub struct IssuedDeviceCode {
    pub device_code: SecretString,
    pub user_code: String,
    pub expires_in: i64,
    pub interval: i64,
}

/// Outcome of one device-token poll.
#[derive(Debug)]
pub enum DeviceTokenPoll {
    Authorized(IssuedSession),
    Pending,
    SlowDown {
        interval_secs: i64,
    },
    Expired,
    Consumed,
    Unknown,
    /// Permanent refusal: the approver lost access. Not a storage failure.
    Denied,
}

#[derive(Debug)]
pub struct SwitchedSession {
    pub tenant_slug: String,
    /// Keeps the original session's expiry: only a login starts a new lifetime.
    pub session: IssuedSession,
}

/// Session and device-code state machine over the identity store.
#[derive(Clone)]
pub struct AuthService {
    identity_store: Arc<dyn IdentityStore>,
    clock: Arc<dyn Clock>,
}

impl AuthService {
    #[must_use]
    pub fn new(identity_store: Arc<dyn IdentityStore>, clock: Arc<dyn Clock>) -> Self {
        Self {
            identity_store,
            clock,
        }
    }

    fn session_expiry(now: DateTime<Utc>) -> Result<DateTime<Utc>, AuthError> {
        now.checked_add_signed(chrono::Duration::seconds(i64::from(SESSION_MAX_AGE_SECS)))
            .ok_or(AuthError::ExpiryOutOfRange)
    }

    /// Mints and persists a full-lifetime session for an already
    /// authenticated user. The caller is responsible for that authentication.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] when the session cannot be persisted.
    pub async fn create_session(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        kind: SessionKind,
    ) -> Result<IssuedSession, AuthError> {
        let now = self.clock.now();
        let token = mint_session_id();
        self.identity_store
            .create_session(&NewSession {
                token_sha256: hash_session_token(&token),
                user_id,
                tenant_id,
                kind,
                expires_at: Self::session_expiry(now)?,
                created_at: now,
            })
            .await?;
        Ok(IssuedSession {
            token: token.into(),
            expires_in: SESSION_MAX_AGE_SECS,
        })
    }

    /// Verifies a local username and password and mints a session of `kind`
    /// in the account's personal tenant. The caller checks that local login is
    /// enabled and throttles attempts.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidCredentials`] for any wrong, unknown or disabled
    /// account, or a storage error.
    pub async fn local_login(
        &self,
        username: &str,
        password: SecretString,
        kind: SessionKind,
    ) -> Result<IssuedSession, AuthError> {
        let username = local_auth::normalize_username(username)
            .filter(|_| password.expose_secret().chars().count() <= 128)
            .ok_or(AuthError::InvalidCredentials)?;
        let stored = self.identity_store.local_password_hash(&username).await?;
        if !verify_password_blocking(stored.clone(), password).await {
            return Err(AuthError::InvalidCredentials);
        }
        let verified_hash = stored.ok_or(AuthError::InvalidCredentials)?;
        let now = self.clock.now();
        let outcome = self
            .identity_store
            .sync_login(
                ProviderKind::Local.as_str(),
                &ExternalIdentity {
                    subject: username.clone(),
                    login: username.clone(),
                    email: None,
                },
                &[],
                now,
            )
            .await?;
        let token = mint_session_id();
        let created = self
            .identity_store
            .create_local_session(
                &username,
                &verified_hash,
                &NewSession {
                    token_sha256: hash_session_token(&token),
                    user_id: outcome.user_id,
                    tenant_id: outcome.personal_tenant_id,
                    kind,
                    expires_at: Self::session_expiry(now)?,
                    created_at: now,
                },
            )
            .await?;
        if !created {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(IssuedSession {
            token: token.into(),
            expires_in: SESSION_MAX_AGE_SECS,
        })
    }

    /// Issues a device+user code pair (RFC 8628 §3.1), retrying on a user
    /// code collision.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] when no code could be persisted.
    pub async fn create_device_code(&self) -> Result<IssuedDeviceCode, AuthError> {
        let now = self.clock.now();
        let expires_at = now
            .checked_add_signed(chrono::Duration::seconds(DEVICE_CODE_TTL_SECS))
            .ok_or(AuthError::ExpiryOutOfRange)?;
        let device_code = SecretString::from(mint_session_id());
        let mut attempt = 1;
        loop {
            let user_code = mint_user_code();
            let request = NewDeviceCode {
                device_code_sha256: hash_session_token(device_code.expose_secret()),
                user_code: user_code.clone(),
                expires_at,
                created_at: now,
                next_poll_at: now,
                interval_secs: DEVICE_CODE_INTERVAL_SECS,
            };
            match self.identity_store.create_device_code(&request).await {
                Ok(()) => {
                    return Ok(IssuedDeviceCode {
                        device_code,
                        user_code,
                        expires_in: DEVICE_CODE_TTL_SECS,
                        interval: DEVICE_CODE_INTERVAL_SECS,
                    });
                }
                Err(err) if attempt >= USER_CODE_ATTEMPTS => return Err(err.into()),
                Err(err) => tracing::debug!(error = %err, "device code create retry"),
            }
            attempt += 1;
        }
    }

    /// Marks `user_code` approved by `user_id` for one of their tenants. No
    /// session is minted until the device next polls.
    /// `approver_session_expires_at` is the expiry of the browser session
    /// that signed the approval; the minted CLI session is capped at it.
    ///
    /// # Errors
    ///
    /// [`AuthError::TenantNotFound`] when the user has no tenant `tenant_slug`,
    /// [`AuthError::InvalidUserCode`] when the code cannot be approved.
    pub async fn authorize_device_code(
        &self,
        user_id: Uuid,
        tenant_slug: &str,
        user_code: &str,
        approver_session_expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let tenants = self.identity_store.list_user_tenants(user_id).await?;
        let tenant = tenants
            .iter()
            .find(|t| t.slug == tenant_slug)
            .ok_or(AuthError::TenantNotFound)?;
        let user_code = user_code.trim().to_ascii_uppercase();
        let approved = self
            .identity_store
            .authorize_device_code(
                &user_code,
                user_id,
                tenant.tenant_id,
                approver_session_expires_at,
                self.clock.now(),
            )
            .await?;
        if approved {
            Ok(())
        } else {
            Err(AuthError::InvalidUserCode)
        }
    }

    /// Polls a device code (RFC 8628 §3.4). Throttling is per code: an early
    /// poll gets [`DeviceTokenPoll::SlowDown`] with the doubled interval. The
    /// session token is returned once; later polls get `Consumed`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] on a storage failure.
    pub async fn poll_device_code(&self, device_code: &str) -> Result<DeviceTokenPoll, AuthError> {
        let now = self.clock.now();
        let token = mint_session_id();
        // user/tenant placeholders: the store substitutes the values recorded
        // at approval time when it consumes the code.
        let candidate = NewSession {
            token_sha256: hash_session_token(&token),
            user_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            kind: SessionKind::Cli,
            expires_at: Self::session_expiry(now)?,
            created_at: now,
        };
        let outcome = self
            .identity_store
            .poll_device_code(&hash_session_token(device_code), &candidate, now)
            .await?;
        Ok(match outcome {
            DevicePoll::Unknown => DeviceTokenPoll::Unknown,
            DevicePoll::Expired => DeviceTokenPoll::Expired,
            DevicePoll::Consumed => DeviceTokenPoll::Consumed,
            DevicePoll::Pending => DeviceTokenPoll::Pending,
            DevicePoll::SlowDown { interval_secs } => DeviceTokenPoll::SlowDown { interval_secs },
            DevicePoll::Denied => DeviceTokenPoll::Denied,
            DevicePoll::Authorized { expires_at } => DeviceTokenPoll::Authorized(IssuedSession {
                token: token.into(),
                // Report the persisted session's actual remaining lifetime:
                // it may be capped below the full session age at the
                // approving session's expiry.
                expires_in: u32::try_from((expires_at - now).num_seconds()).unwrap_or(0),
            }),
        })
    }

    async fn resolve(
        &self,
        token_sha256: &Sha256Hex,
        kind: SessionKind,
    ) -> Result<ResolvedSession, AuthError> {
        self.identity_store
            .resolve_session(token_sha256, self.clock.now())
            .await?
            .filter(|session| session.kind == kind)
            .ok_or(AuthError::Unauthenticated)
    }

    /// Lists the tenants the session's user belongs to, for tenant pickers.
    ///
    /// # Errors
    ///
    /// [`AuthError::Unauthenticated`] or a storage error.
    pub async fn list_tenants(
        &self,
        token_sha256: &Sha256Hex,
        kind: SessionKind,
    ) -> Result<Vec<TenantMembershipInfo>, AuthError> {
        let record = self.resolve(token_sha256, kind).await?;
        self.list_tenants_for_user(record.user_id).await
    }

    /// Lists the tenants `user_id` belongs to. Callers must already have
    /// authenticated `user_id` (e.g. from a resolved browser session).
    ///
    /// # Errors
    ///
    /// A storage error.
    pub async fn list_tenants_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembershipInfo>, AuthError> {
        Ok(self.identity_store.list_user_tenants(user_id).await?)
    }

    /// Rotates a live session of kind onto another of its user's tenants,
    /// named by slug or UUID. The old token stops working.
    ///
    /// # Errors
    ///
    /// [`AuthError::Unauthenticated`], [`AuthError::TenantNotFound`], or a
    /// storage error (`Forbidden` if the session or membership vanished).
    pub async fn switch_tenant(
        &self,
        token_sha256: &Sha256Hex,
        kind: SessionKind,
        tenant_ref: &str,
    ) -> Result<SwitchedSession, AuthError> {
        let record = self.resolve(token_sha256, kind).await?;
        let tenants = self
            .identity_store
            .list_user_tenants(record.user_id)
            .await?;
        let tenant = tenants
            .iter()
            .find(|t| t.slug == tenant_ref || t.tenant_id.to_string() == tenant_ref)
            .ok_or(AuthError::TenantNotFound)?;
        let now = self.clock.now();
        // Negative once the session has expired since it was resolved above.
        let expires_in = u32::try_from((record.expires_at - now).num_seconds())
            .map_err(|_| AuthError::Unauthenticated)?;
        let token = mint_session_id();
        self.identity_store
            .rotate_session(
                token_sha256,
                &NewSession {
                    token_sha256: hash_session_token(&token),
                    user_id: record.user_id,
                    tenant_id: tenant.tenant_id,
                    kind: record.kind,
                    expires_at: record.expires_at,
                    created_at: now,
                },
                now,
            )
            .await?;
        Ok(SwitchedSession {
            tenant_slug: tenant.slug.clone(),
            session: IssuedSession {
                token: token.into(),
                expires_in,
            },
        })
    }

    /// Revokes a session. A no-op when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] on a storage failure, so callers never report a
    /// revocation that did not happen.
    pub async fn logout(&self, token_sha256: &Sha256Hex) -> Result<(), AuthError> {
        self.identity_store
            .revoke_session(token_sha256, self.clock.now())
            .await?;
        Ok(())
    }
}
