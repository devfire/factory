//! Persistence port for users, tenants, sessions, and OAuth transients.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    AuthContext, ConsumedAuthRequest, DeviceCodeInfo, DevicePoll, ExternalIdentity, GroupSync,
    MembershipAuditCursor, MembershipAuditEvent, NewAuthRequest, NewDeviceCode, NewSession,
    ResolvedSession, SyncOutcome, TenantMembershipInfo, TenantRole,
};
use crate::error::IdentityStoreError;
use crate::ids::Sha256Hex;

/// Persistence port for users, tenants, sessions, and OAuth transients.
#[async_trait]
pub trait IdentityStore: crate::identity_admin::IdentityAdminStore {
    /// Upserts the external identity, ensures the personal tenant (owner),
    /// skips memberships an administrator removed,
    /// reconciles group memberships for `provider` (removes stale ones,
    /// upserts `groups`), and returns the outcome. Group memberships set by
    /// [`Self::grant_tenant_access`] keep their role and are never removed.
    async fn sync_login(
        &self,
        provider: &str,
        identity: &ExternalIdentity,
        groups: &[GroupSync],
        now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError>;

    /// Resolves a non-expired, non-revoked session by token hash.
    async fn resolve_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ResolvedSession>, IdentityStoreError>;

    async fn create_session(&self, session: &NewSession) -> Result<(), IdentityStoreError>;

    /// Marks a session revoked at `now`. No-op if absent.
    async fn revoke_session(
        &self,
        token_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError>;

    /// Rotates a session to another tenant of the same user: verifies the
    /// membership, revokes `old`, inserts `new`. Errors if not a member.
    ///
    /// The new session never outlives the old one: its expiry is capped at the
    /// old session's, so rotation cannot stand in for a login (which is what
    /// re-syncs memberships).
    async fn rotate_session(
        &self,
        old_token_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError>;

    async fn create_auth_request(&self, request: &NewAuthRequest)
    -> Result<(), IdentityStoreError>;

    /// Atomically deletes and returns the auth request if still valid at `now`.
    async fn consume_auth_request(
        &self,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedAuthRequest>, IdentityStoreError>;

    /// Persists a device code. Errors on `user_code` conflict (caller retries
    /// with a fresh code).
    async fn create_device_code(&self, code: &NewDeviceCode) -> Result<(), IdentityStoreError>;

    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeInfo>, IdentityStoreError>;

    /// Marks a device code authorized by (user, tenant), recording the
    /// approving browser session's expiry so the minted CLI session can be
    /// capped at it. False if the code is unknown, expired, already
    /// authorized, or already consumed: the first approval wins.
    async fn authorize_device_code(
        &self,
        user_code: &str,
        user_id: Uuid,
        tenant_id: Uuid,
        approver_session_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError>;

    /// Polls a device code. On `Authorized`, persists `new_session` (with the
    /// tenant recorded at approval time, capped at the approving session's
    /// expiry) and marks the code consumed, in one transaction. Returns
    /// `Denied` — not an error — when the approver no longer holds a
    /// membership, is disabled, or is gone: a permanent refusal callers must
    /// not treat as temporary. Early polls advance `next_poll_at` and
    /// double the interval.
    async fn poll_device_code(
        &self,
        device_code_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<DevicePoll, IdentityStoreError>;

    /// Lists a user's tenant memberships (role order: owner, admin, member).
    async fn list_user_tenants(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembershipInfo>, IdentityStoreError>;

    /// Offline break-glass grant: upserts user+identity for
    /// (`provider`, `subject`) and grants `role` in the tenant named by slug
    /// or UUID. Returns the user id. Used before any login exists, so the
    /// identity's login snapshot starts empty. An unknown tenant is
    /// [`IdentityStoreError::TenantNotFound`]. Replaces any existing membership and,
    /// in group tenants, outlives later login syncs.
    async fn grant_tenant_access(
        &self,
        tenant_ref: &str,
        provider: &str,
        subject: &str,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<Uuid, IdentityStoreError>;

    /// Admin-only (re-checked vs `tenant_memberships`): revoke target's live
    /// sessions in actor's tenant; returns count. Non-admin/self = `Forbidden`.
    async fn revoke_user_sessions(
        &self,
        actor: &AuthContext,
        target_user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<u64, IdentityStoreError>;

    /// Admin-only: newest-first membership audit events for the actor's tenant.
    ///
    /// Ordered by `created_at DESC, id DESC`. `after` is the keyset cursor
    /// of the last row of the previous page (`None` for the first page).
    async fn list_membership_audit(
        &self,
        actor: &AuthContext,
        limit: u32,
        after: Option<MembershipAuditCursor>,
    ) -> Result<Vec<MembershipAuditEvent>, IdentityStoreError>;

    /// Deletes expired sessions/auth-requests/device-codes (bounded), returning
    /// the number of sessions removed.
    async fn purge_identity_transients(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, IdentityStoreError>;

    /// Creates (or updates) a local username/password account: upserts the
    /// `provider = "local"` identity + personal tenant (owner) exactly like
    /// a login sync, and stores `password_hash` (Argon2id PHC) as its
    /// credential. `username` must already be normalized
    /// ([`crate::local_auth::normalize_username`]). Used by startup
    /// provisioning and by password resets via re-provisioning.
    ///
    /// Atomic, and always treated as a password change: it revokes all of
    /// the user's sessions and unredeemed device approvals, so callers must
    /// not store an unchanged password again.
    async fn upsert_local_user(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<SyncOutcome, IdentityStoreError>;

    /// Returns the stored Argon2id PHC hash for a normalized local
    /// `username`, or `None` if no such enabled local account exists.
    async fn local_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, IdentityStoreError>;

    /// Creates the local account only if no such username exists, returning
    /// whether this call inserted it. Unlike `upsert_local_user` it never
    /// overwrites an existing credential or revokes sessions, so concurrent
    /// first-start replicas cannot each print a generated password of which
    /// only one works. Used by startup provisioning's generated-password path.
    async fn insert_local_user_if_absent(
        &self,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityStoreError>;

    /// Whether any local account exists (startup provisioning only
    /// auto-generates a password when this is `false`, so restarts never
    /// rotate or re-log the credential).
    async fn has_local_user(&self) -> Result<bool, IdentityStoreError>;
}
