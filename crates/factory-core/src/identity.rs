//! Provider-agnostic identity core (spec-multi-tenancy-identity, phase 1).
//!
//! The access token used during OAuth code exchange never leaves a
//! [`IdentityProvider`] implementation: exchange + identity/membership fetch
//! are one collapsed operation, and the token is discarded inside it.

use std::collections::HashMap;
use std::hash::BuildHasher;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::error::SharedStoreError;
use crate::ids::Sha256Hex;

mod store;
pub use self::store::IdentityStore;

/// Identity provider kinds. Persisted as TEXT so new providers need no migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderKind {
    Github,
    Gitlab,
    Local,
}

db_enum!(ProviderKind, parse_opt {
    Github => "github",
    Gitlab => "gitlab",
    Local => "local",
});

/// Role inside an external group (e.g. a GitHub org), before tenant mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExternalRole {
    Admin,
    Member,
}

/// Role inside a factory tenant. `Owner` exists only on personal/legacy tenants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TenantRole {
    Owner,
    Admin,
    Member,
}

db_enum!(TenantRole, parse_opt {
    Owner => "owner",
    Admin => "admin",
    Member => "member",
});

impl TenantRole {
    /// Admin gate: `owner` and `admin` may administer the tenant; `member` may not.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// How a session was minted: browser cookie vs device-flow CLI token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionKind {
    Browser,
    Cli,
}

db_enum!(SessionKind, parse_opt {
    Browser => "browser",
    Cli => "cli",
});

/// Immutable external subject (e.g. numeric GitHub user id) + mutable login snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalIdentity {
    pub subject: String,
    pub login: String,
    pub email: Option<String>,
}

/// One active external group membership (already filtered to active by the provider).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalMembership {
    pub external_group_id: String,
    pub name: String,
    pub role: ExternalRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    pub identity: ExternalIdentity,
    pub memberships: Vec<ExternalMembership>,
}

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("OAuth code exchange failed")]
    ExchangeFailed,
    #[error("external identity fetch failed")]
    IdentityFetchFailed,
    #[error("external membership fetch failed")]
    MembershipFetchFailed,
    #[error("invalid response from identity provider: {0}")]
    InvalidResponse(String),
    #[error("failed to build OAuth HTTP client")]
    ClientBuildFailed,
}

/// Consumer-owned identity provider port. Implementations are workspace-only
/// by convention; the trait stays unsealed so integration tests can substitute
/// an in-memory fake.
#[async_trait]
pub trait IdentityProvider: Send + Sync + 'static {
    fn kind(&self) -> ProviderKind;
    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url;
    /// Exchanges `code` (with PKCE `verifier`) and fetches identity +
    /// active memberships in one operation. The provider access token is
    /// used internally and discarded — never returned, stored, or logged.
    async fn authenticate(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<AuthenticatedIdentity, IdentityError>;
}

/// Authenticated caller context injected into request handlers and passed
/// to every tenant-scoped store port method.
///
/// `login` is a display snapshot for actor columns (`created_by`/`reviewer`
/// TEXT); identity is the immutable `user_id`. Store queries filter on
/// `tenant_id`, so a cross-tenant id never resolves (see `NotFound`
/// mapping in the store layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub role: TenantRole,
    pub login: String,
}

impl AuthContext {
    /// Actor label persisted in legacy TEXT actor columns (display snapshot).
    #[must_use]
    pub fn actor_label(&self) -> &str {
        &self.login
    }

    /// System-plane context for worker-internal reads scoped to one
    /// tenant (e.g. artifact fetches for a claimed task).
    ///
    /// There is no user: `user_id` is nil, `login` is `"system"`, and
    /// `role` is `Member`. Scoped read methods use only `tenant_id` from
    /// this context; it must never be used for create/approve paths,
    /// which persist actor ids.
    #[must_use]
    pub fn system_for_tenant(tenant_id: Uuid) -> Self {
        Self {
            user_id: Uuid::nil(),
            tenant_id,
            tenant_slug: String::new(),
            role: TenantRole::Member,
            login: "system".to_owned(),
        }
    }
}

impl AuthContext {
    /// Fails closed unless the caller's tenant role is admin/owner.
    ///
    /// # Errors
    /// Returns [`SharedStoreError::Forbidden`] for member-role callers.
    pub fn require_admin(&self, action: &str) -> Result<(), SharedStoreError> {
        if self.role.is_admin() {
            Ok(())
        } else {
            Err(SharedStoreError::Forbidden {
                reason: format!("{action} requires tenant admin role"),
            })
        }
    }
}

/// A session resolved by token hash at `now`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSession {
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub role: TenantRole,
    pub login: String,
    pub kind: SessionKind,
    pub expires_at: DateTime<Utc>,
}

impl ResolvedSession {
    #[must_use]
    pub fn context(&self) -> AuthContext {
        AuthContext {
            user_id: self.user_id,
            tenant_id: self.tenant_id,
            tenant_slug: self.tenant_slug.clone(),
            role: self.role,
            login: self.login.clone(),
        }
    }
}

/// Parameters for persisting a newly minted factory session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub token_sha256: Sha256Hex,
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub kind: SessionKind,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Diff `before`→`after` memberships into audit `(tenant, event, new_role)` rows.
#[must_use]
pub fn membership_audit_diff<S1: BuildHasher, S2: BuildHasher>(
    before: &HashMap<Uuid, TenantRole, S1>,
    after: &HashMap<Uuid, TenantRole, S2>,
) -> Vec<(Uuid, &'static str, Option<TenantRole>)> {
    let mut out = Vec::new();
    for (tenant_id, role) in after {
        match before.get(tenant_id) {
            None => out.push((*tenant_id, "membership_granted", Some(*role))),
            Some(old) if old != role => {
                out.push((*tenant_id, "membership_role_changed", Some(*role)));
            }
            Some(_) => {}
        }
    }
    for tenant_id in before.keys() {
        if !after.contains_key(tenant_id) {
            out.push((*tenant_id, "membership_removed", None));
        }
    }
    out
}

/// Keyset cursor for membership audit lists ordered by `created_at DESC, id
/// DESC`: the sort key and id of the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembershipAuditCursor {
    pub created_at: DateTime<Utc>,
    pub id: i64,
}

/// One membership audit row (migration `0011`); `actor_user_id` is `None`
/// only for the offline grant. `role` is the post-change role, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipAuditEvent {
    pub id: i64,
    pub tenant_id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub target_user_id: Uuid,
    pub event_type: String,
    pub role: Option<TenantRole>,
    pub created_at: DateTime<Utc>,
}

/// Tenant membership info returned to callers (login sync, tenant lists).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantMembershipInfo {
    pub tenant_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub kind: String,
    pub role: TenantRole,
}

/// Outcome of a login membership sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub user_id: Uuid,
    pub personal_tenant_id: Uuid,
    pub memberships: Vec<TenantMembershipInfo>,
}

/// A group tenant to upsert during login sync (admission already decided).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSync {
    pub external_group_id: String,
    pub name: String,
    pub role: TenantRole,
}

#[derive(Debug, Clone)]
pub struct NewAuthRequest {
    pub state_sha256: Sha256Hex,
    pub code_verifier: SecretString,
    pub next: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ConsumedAuthRequest {
    pub code_verifier: SecretString,
    pub next: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDeviceCode {
    pub device_code_sha256: Sha256Hex,
    pub user_code: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub next_poll_at: DateTime<Utc>,
    pub interval_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCodeInfo {
    pub user_code: String,
    pub expires_at: DateTime<Utc>,
    pub authorized_at: Option<DateTime<Utc>>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub user_id: Option<Uuid>,
    pub tenant_id: Option<Uuid>,
    /// Expiry of the browser session that approved the code. The minted
    /// CLI session never outlives it: membership is only re-synced at
    /// login, and the approving session's lifetime bounds that staleness.
    /// `None` until approval (or for codes approved before this was
    /// recorded).
    pub approver_session_expires_at: Option<DateTime<Utc>>,
}

/// Result of one device-token poll. `Authorized` means the accompanying
/// [`NewSession`] was persisted and the code marked consumed atomically;
/// `expires_at` is the persisted session's expiry (the candidate's,
/// capped at the approving session's). `Denied` is a permanent refusal —
/// the approver is no longer a member, is disabled, or is gone — and is
/// distinct from a storage failure so callers stop polling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePoll {
    Unknown,
    Expired,
    Consumed,
    Pending,
    SlowDown { interval_secs: i64 },
    Authorized { expires_at: DateTime<Utc> },
    Denied,
}
