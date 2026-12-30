//! Per-tenant LLM provider connections (issue #52, Phase 4 of #51):
//! domain types, the enrollment/materialization seams, and the
//! [`LlmProviderStore`] persistence port. Secrets exist here only as HPKE
//! ciphertext ([`LlmProviderConnection::secret_encrypted`]); plaintext lives
//! briefly in [`MintedCredential`] / [`ResolvedCredential`] and is zeroized
//! on drop via `SecretString`/`SecretBox`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde_json::Value;
use uuid::Uuid;

use crate::error::LlmProviderStoreError;
use crate::identity::AuthContext;
use crate::ids::{AttemptId, Sha256Hex};

pub use crate::llm_enrollment::{
    CredentialMaterial, CredentialResolveError, CredentialSource, LlmEnrollmentRegistry,
    LlmLoginError, LlmProviderEnrollment, LlmProviderKind, MintedCredential, ResolvedCredential,
};

/// Upper bound on LLM provider ids in one binding/run request. Every id
/// costs queries and a persisted row, so an unbounded list is a cheap
/// resource-exhaustion vector.
pub const MAX_LLM_PROVIDER_IDS: usize = 64;

/// Upper bound on connections returned by `list_connections`.
pub const MAX_LLM_PROVIDER_CONNECTIONS: i64 = 1000;

/// One tenant's provider connection (migration `0012`). `secret_encrypted`
/// is HPKE ciphertext or `None` for federation connections — plaintext
/// never appears in this struct.
#[derive(Debug, Clone, PartialEq)]
pub struct LlmProviderConnection {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kind: LlmProviderKind,
    pub display_name: String,
    pub key_label: Option<String>,
    pub account_label: Option<String>,
    pub config_json: Value,
    pub secret_encrypted: Option<Vec<u8>>,
    pub key_id: Option<String>,
    pub provider_expires_at: Option<DateTime<Utc>>,
    pub local_expires_at: Option<DateTime<Utc>>,
    pub spend_ceiling_micros_usd: Option<i64>,
    pub spent_micros_usd: i64,
    pub last_validated_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    /// Actor of the latest connect/relogin.
    pub connected_by_user_id: Option<Uuid>,
    /// Immutable actor of the first connect.
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl LlmProviderConnection {
    /// Stable, immutable human-readable reference for this connection:
    /// `<kind>-<first 12 hex of the UUID>`. Derived only from `kind` + `id`
    /// (both immutable after insert), so it can be pinned from a workflow
    /// revision (`llm_provider_ref`) and compared against the live binding
    /// at grant-mint time. Tenant scope always comes from the caller's
    /// auth context + composite FKs — the ref itself authorizes nothing.
    #[must_use]
    pub fn provider_ref(&self) -> String {
        provider_ref_for(&self.kind, self.id)
    }

    /// Federation connections have no stored secret (`secret_encrypted` and
    /// `key_id` both `None`, enforced by the `0012` CHECK).
    #[must_use]
    pub fn has_secret(&self) -> bool {
        self.secret_encrypted.is_some()
    }

    /// Factory-local eligibility at grant-mint time (Phase 2 enforces):
    /// enabled and not past either expiry.
    #[must_use]
    pub fn is_usable_at(&self, now: DateTime<Utc>) -> bool {
        self.enabled
            && self.local_expires_at.is_none_or(|e| now < e)
            && self.provider_expires_at.is_none_or(|e| now < e)
    }
}

/// Replacement credential material for a relogin (sealed ciphertext +
/// its key id, from the fresh provider login).
#[derive(Debug, Clone, PartialEq)]
pub struct ReloginSecret {
    pub secret_encrypted: Option<Vec<u8>>,
    pub key_id: Option<String>,
    pub provider_expires_at: Option<DateTime<Utc>>,
    pub account_label: Option<String>,
}

/// Insert payload for a newly connected credential. `id` must be generated
/// by the caller BEFORE sealing (it is part of the HPKE AAD).
#[derive(Debug, Clone)]
pub struct NewLlmProviderConnection {
    pub id: Uuid,
    pub kind: LlmProviderKind,
    pub display_name: String,
    pub key_label: Option<String>,
    pub account_label: Option<String>,
    pub config_json: Value,
    pub secret_encrypted: Option<Vec<u8>>,
    pub key_id: Option<String>,
    pub provider_expires_at: Option<DateTime<Utc>>,
}

/// Local-policy patch for `PATCH /v1/llm-providers/{id}`. Outer `Option`
/// = field present in the patch; inner `Option` = new value (`None` clears
/// a nullable policy). Secret material is never patchable — relogin only.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LlmProviderPatch {
    pub display_name: Option<String>,
    pub enabled: Option<bool>,
    /// Non-secret provider config replacement (federation kinds;
    /// validated against the kind's enrollment before patching).
    pub config_json: Option<Value>,
    pub local_expires_at: Option<Option<DateTime<Utc>>>,
    pub spend_ceiling_micros_usd: Option<Option<i64>>,
}

/// Derives the [`LlmProviderConnection::provider_ref`] for a kind + id pair
/// (binding rows carry only those two fields).
#[must_use]
pub fn provider_ref_for(kind: &LlmProviderKind, id: Uuid) -> String {
    let short: String = id.simple().to_string().chars().take(12).collect();
    format!("{}-{short}", kind.as_str())
}

/// One workflow binding row (metadata: which connection, which kind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmProviderBinding {
    pub llm_provider_id: Uuid,
    pub kind: LlmProviderKind,
}

/// Transient PKCE state of an interactive provider login (10-min rows,
/// atomically consumed at callback).
#[derive(Debug, Clone)]
pub struct NewLlmAuthRequest {
    pub state_sha256: Sha256Hex,
    pub code_verifier: SecretString,
    pub provider_kind: LlmProviderKind,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    /// `Some` only for relogin of that exact connection.
    pub relogin_provider_id: Option<Uuid>,
    /// Provider-side label sent at authorize time; persisted onto the
    /// connection row at callback (disconnect surfaces it for revocation).
    pub key_label: Option<String>,
    pub next: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// A consumed auth request that passed expiry + still-admin re-verification
/// inside the consuming store call.
#[derive(Debug, Clone)]
pub struct ConsumedLlmAuthRequest {
    pub code_verifier: SecretString,
    pub provider_kind: LlmProviderKind,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub relogin_provider_id: Option<Uuid>,
    pub key_label: Option<String>,
    pub next: String,
}

/// Audit action names persisted in `llm_provider_audit_events` (CHECK list
/// in migration `0012` — keep in sync).
pub mod audit {
    pub const CONNECTED: &str = "connected";
    pub const DISCONNECTED: &str = "disconnected";
    pub const RELOGIN: &str = "relogin";
    pub const UPDATED: &str = "updated";
    pub const ENABLED: &str = "enabled";
    pub const DISABLED: &str = "disabled";
    pub const BOUND: &str = "bound";
    pub const UNBOUND: &str = "unbound";
    pub const BINDINGS_REPLACED: &str = "bindings_replaced";
}

/// Persistence port for LLM provider connections, bindings, and transient
/// login state. Every method is tenant-scoped through [`AuthContext`];
/// cross-tenant ids resolve to `None`/`NotFound` (404, never 403).
/// Mutations write audit rows in the same transaction as the change.
/// Connection/binding writes additionally require a tenant admin/owner
/// role (enforced by the store, not just the API handlers); run
/// validation/attachment and execution loads stay open to any tenant
/// member because run creation is not admin-gated.
#[async_trait]
pub trait LlmProviderStore: Send + Sync + 'static {
    async fn create_llm_auth_request(
        &self,
        request: &NewLlmAuthRequest,
    ) -> Result<(), LlmProviderStoreError>;

    /// Atomically deletes and returns the auth request iff it is unexpired,
    /// was started by `auth`'s user in `auth`'s tenant, and that user is still
    /// an owner/admin there. Anyone else's state is left untouched, so a
    /// forwarded link attaches nothing and does not cancel the owner's login.
    /// The owner's row is consumed even when the role check fails, so a replay
    /// is impossible.
    async fn consume_llm_auth_request(
        &self,
        auth: &AuthContext,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedLlmAuthRequest>, LlmProviderStoreError>;

    /// Deletes expired auth requests (bounded), returning the count.
    async fn purge_expired_llm_auth_requests(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, LlmProviderStoreError>;

    /// Persists a freshly minted connection (+ `connected` audit).
    /// `created_by` and `connected_by` are both the actor.
    async fn insert_connection(
        &self,
        auth: &AuthContext,
        new: &NewLlmProviderConnection,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError>;

    /// Replaces secret material (+ `key_id`, expiries, labels) on the
    /// exact row, bumps `connected_by`, preserves `created_by` and
    /// `spent_micros_usd` (cumulative ceiling — never reset by relogin).
    async fn update_connection_secret(
        &self,
        auth: &AuthContext,
        id: Uuid,
        secret: &ReloginSecret,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError>;

    /// Full row including ciphertext — internal callers only (worker
    /// decrypt, tests). API responses must map through metadata DTOs.
    async fn get_connection(
        &self,
        auth: &AuthContext,
        id: Uuid,
    ) -> Result<Option<LlmProviderConnection>, LlmProviderStoreError>;

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError>;

    /// Applies a local-policy patch (+ audit). Neither actor column moves.
    async fn patch_connection(
        &self,
        auth: &AuthContext,
        id: Uuid,
        patch: &LlmProviderPatch,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError>;

    /// Disconnect: deletes the row, cascading workflow bindings. Run
    /// snapshots are retained as disabled tombstones (issue #327), so an
    /// in-flight run fails closed instead of billing global env keys.
    /// Returns whether a row existed. (Provider-side revocation is the
    /// admin's action — standard minted keys cannot self-revoke.)
    async fn delete_connection(
        &self,
        auth: &AuthContext,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError>;

    /// Bindings for a workflow owned by the actor's tenant.
    ///
    /// # Errors
    /// `WorkflowNotFound` when the workflow is absent or
    /// belongs to another tenant.
    async fn list_workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<LlmProviderBinding>, LlmProviderStoreError>;

    /// Binds one connection, superseding any existing binding of the same
    /// kind on this workflow (idempotent when re-binding the same connection).
    /// At most one binding per kind per workflow is enforced by the database
    /// (`UNIQUE` in `0012`).
    ///
    /// # Errors
    /// `WorkflowNotFound` / [`LlmProviderStoreError::LlmProviderNotFound`]
    /// for absent or cross-tenant ids.
    async fn bind_workflow_llm_provider(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderBinding, LlmProviderStoreError>;

    /// Unbinds one pair; returns whether a binding existed.
    async fn unbind_workflow_llm_provider(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError>;

    /// Atomically replaces a workflow's whole binding set.
    async fn replace_workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_ids: &[Uuid],
        now: DateTime<Utc>,
    ) -> Result<Vec<LlmProviderBinding>, LlmProviderStoreError>;

    /// Execution-plane load for the worker (issue #52 Phase 2): full rows
    /// (including ciphertext) from the run's creation-time snapshot;
    /// a snapshotted connection deleted mid-run surfaces as a disabled
    /// tombstone so resolution fails closed (issue #327); only legacy
    /// pre-snapshot saved-workflow runs
    /// (`llm_providers_snapshotted = false`) fall back to the workflow's
    /// live bindings — snapshotted runs never do (issue #83).
    /// Tenant-scoped by
    /// construction — the worker plane is trusted and carries no user
    /// session, so the tenant id comes from the claimed run row, never
    /// from client input. No caching: callers load at task start.
    ///
    /// # Errors
    /// Propagates storage failures; an absent workflow/run simply yields
    /// no rows (resolution then fails closed as unbound).
    async fn load_execution_connections(
        &self,
        tenant_id: Uuid,
        workflow_id: Option<Uuid>,
        run_id: Uuid,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError>;

    /// Atomically reserves up to `amount_micros` of the connection's
    /// remaining spend ceiling (`spend_ceiling - spent - active
    /// reservations`) for `attempt_id` (issue #524). Returns the amount
    /// actually reserved (`0` when the ceiling is already exhausted;
    /// `amount_micros` unchanged when the connection has no ceiling —
    /// nothing to protect). Idempotent per `(attempt_id, connection_id)`:
    /// re-reserving returns the already-reserved amount without
    /// double-counting. Concurrent reservations on one connection
    /// serialize on its row lock, so parallel steps can never reserve
    /// more than the ceiling minus recorded spend.
    /// Worker-plane, tenant-agnostic: the connection id is a globally
    /// unique PK and the caller is trusted.
    ///
    /// # Errors
    /// [`LlmProviderStoreError::LlmProviderNotFound`] for an unknown
    /// connection; storage failures propagate (transient when the
    /// backend is unhealthy, so the caller can schedule a retry).
    async fn reserve_spend(
        &self,
        attempt_id: AttemptId,
        connection_id: Uuid,
        amount_micros: i64,
        now: DateTime<Utc>,
    ) -> Result<i64, LlmProviderStoreError>;

    /// Settles (releases) every active spend reservation of `attempt_id`:
    /// the recorded spend takes over as the ceiling accounting and the
    /// reserved amount is freed. Idempotent; also called by the
    /// maintenance sweep for attempts that are no longer running
    /// (lease reclaim, worker crash, pre-flight failure that never
    /// recorded spend).
    async fn settle_spend_reservations(
        &self,
        attempt_id: AttemptId,
        now: DateTime<Utc>,
    ) -> Result<(), LlmProviderStoreError>;
}
