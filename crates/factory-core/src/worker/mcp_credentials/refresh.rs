//! The part of an OAuth refresh that runs while holding the refresh lease.
//! Once the provider has answered, the stored refresh token may already be
//! spent, so the commit is retried for as long as the lease protects it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use tokio::time::{Instant, sleep, timeout_at};
use tracing::warn;
use uuid::Uuid;

use super::{
    LEASE_EXPIRY_GRACE, LEASE_TTL_SECS, McpExecutionDeps, is_expiring, is_fresh, non_retryable,
    offer, open_bundle, retryable, verify_identity, warn_ttl,
};
use crate::error::{HarnessError, McpStoreError};
use crate::llm_crypto::canonical_mcp_aad;
use crate::mcp::{
    McpEndpointUrl, McpOAuthSecretBundle, McpServerGrantOffer, McpServerRecord,
    RunMcpServerSnapshotEntry,
};
use crate::mcp_oauth::{
    McpRefreshError, McpTokenRefreshRequest, McpTokenRefresher, TokenEndpointAuthMethod,
};
use crate::model::RetryPolicy;

const COMMIT_RETRY: RetryPolicy = RetryPolicy {
    max_attempts: 12,
    initial_interval: Duration::from_millis(200),
    max_interval: Duration::from_secs(4),
    backoff_multiplier: 2.0,
};

pub(super) struct CommittedToken {
    pub(super) access_token: SecretString,
    pub(super) expires_at: Option<DateTime<Utc>>,
}

/// A claimed refresh lease on `row`, valid until `deadline` on the local clock.
pub(super) struct LeasedRefresh<'a> {
    pub(super) deps: &'a McpExecutionDeps,
    pub(super) tenant_id: Uuid,
    pub(super) row: &'a McpServerRecord,
    pub(super) lease_until: DateTime<Utc>,
    pub(super) deadline: Instant,
}

impl LeasedRefresh<'_> {
    /// Refreshes and stores the token pair. `None` means another writer fenced
    /// this lease out. Every error releases the lease, so a retry can claim it
    /// at once instead of waiting for the TTL.
    pub(super) async fn run(
        self,
        refresher: &dyn McpTokenRefresher,
        req: &McpTokenRefreshRequest,
    ) -> Result<Option<CommittedToken>, HarnessError> {
        let result = self.refresh_and_commit(refresher, req).await;
        if result.is_err() {
            self.release().await;
        }
        result
    }

    async fn refresh_and_commit(
        &self,
        refresher: &dyn McpTokenRefresher,
        req: &McpTokenRefreshRequest,
    ) -> Result<Option<CommittedToken>, HarnessError> {
        let name = &self.row.name;
        let new_tokens = match refresher.refresh(req).await {
            Ok(tokens) => tokens,
            Err(McpRefreshError::Rejected { reason }) => {
                let summary = format!("oauth refresh rejected: {reason}");
                // Fenced failure record; a false result means we were fenced out, not a new error.
                self.deps
                    .store
                    .record_oauth_refresh_failure(
                        self.tenant_id,
                        self.row.id,
                        self.row.token_generation,
                        self.lease_until,
                        summary.clone(),
                    )
                    .await
                    .map_err(|e| e.as_harness_error("failed to record MCP refresh failure"))?;
                return Err(non_retryable(format!("MCP server `{name}` {summary}")));
            }
            Err(McpRefreshError::Transient { reason }) => {
                return Err(retryable(format!(
                    "MCP server `{name}` oauth refresh transient failure: {reason}"
                )));
            }
        };
        let bundle = McpOAuthSecretBundle {
            access_token: new_tokens.access_token,
            refresh_token: new_tokens
                .refresh_token
                .or_else(|| Some(req.refresh_token.clone())),
        };
        let (sealed, key_id) = self.seal(&bundle)?;
        let committed = self
            .commit(
                &sealed,
                key_id,
                new_tokens.token_expires_at,
                bundle.has_refresh_token(),
            )
            .await
            .map_err(|e| e.as_harness_error("failed to commit refreshed MCP tokens"))?;
        Ok(committed.then_some(CommittedToken {
            access_token: bundle.access_token,
            expires_at: new_tokens.token_expires_at,
        }))
    }

    /// Seals `bundle` under the row's current key.
    fn seal(&self, bundle: &McpOAuthSecretBundle) -> Result<(Vec<u8>, &str), HarnessError> {
        let row = self.row;
        let bytes = bundle.to_json_bytes().map_err(|e| {
            non_retryable(format!(
                "failed to encode refreshed MCP tokens for `{}`: {e}",
                row.name
            ))
        })?;
        let key_id = row
            .key_id
            .as_deref()
            .ok_or_else(|| non_retryable(format!("MCP server `{}` has no key_id", row.name)))?;
        let ring = self.deps.ring.as_ref().ok_or_else(|| {
            non_retryable(format!(
                "MCP server `{}` requires OAuth but worker has no decryption ring",
                row.name
            ))
        })?;
        let aad = canonical_mcp_aad(
            self.tenant_id,
            row.id.as_uuid(),
            row.auth_mode.as_db_str(),
            key_id,
        );
        let sealed = ring.seal_with_key_id(key_id, &bytes, &aad).map_err(|e| {
            non_retryable(format!(
                "failed to reseal refreshed MCP tokens for `{}`: {e}",
                row.name
            ))
        })?;
        Ok((sealed, key_id))
    }

    /// Commits with backoff until the lease deadline. Repeating is safe: a
    /// commit that landed despite an error bumped the generation, so the next
    /// attempt is fenced out and the caller re-reads the stored token.
    async fn commit(
        &self,
        sealed: &[u8],
        key_id: &str,
        expires_at: Option<DateTime<Utc>>,
        has_refresh_token: bool,
    ) -> Result<bool, McpStoreError> {
        let mut attempt = 1;
        loop {
            let commit = self.deps.store.commit_refreshed_oauth_tokens(
                self.tenant_id,
                self.row.id,
                self.row.token_generation,
                self.lease_until,
                sealed.to_vec(),
                key_id.to_owned(),
                expires_at,
                has_refresh_token,
            );
            let result = timeout_at(self.deadline, commit).await.unwrap_or_else(|_| {
                Err(McpStoreError::Backend {
                    message: "commit did not finish within the refresh lease".to_owned(),
                    source: None,
                })
            });
            let err = match result {
                Err(err) if err.is_transient() => err,
                done => return done,
            };
            let delay = COMMIT_RETRY.next_delay(attempt);
            if attempt >= COMMIT_RETRY.max_attempts || Instant::now() + delay >= self.deadline {
                return Err(err);
            }
            warn!(server = %self.row.name, attempt, error = %err,
                "failed to commit refreshed MCP tokens; retrying");
            sleep(delay).await;
            attempt += 1;
        }
    }

    async fn release(&self) {
        if let Err(err) = self
            .deps
            .store
            .release_oauth_refresh_lease(
                self.tenant_id,
                self.row.id,
                self.row.token_generation,
                self.lease_until,
            )
            .await
        {
            warn!(server = %self.row.name, error = %err,
                "failed to release MCP refresh lease; it stays held until it expires");
        }
    }
}

pub(super) fn build_refresh_request(
    deps: &McpExecutionDeps,
    row: &McpServerRecord,
    bundle: &McpOAuthSecretBundle,
) -> Result<McpTokenRefreshRequest, HarnessError> {
    let meta = row.oauth_metadata.as_ref().ok_or_else(|| {
        non_retryable(format!(
            "MCP server `{}` has no OAuth metadata for refresh",
            row.name
        ))
    })?;
    let profile_name = row
        .oauth_client_profile
        .as_deref()
        .or(meta.client_profile.as_deref());
    let profile = match profile_name {
        Some(name) => Some(deps.operator_clients.by_profile(name).ok_or_else(|| {
            non_retryable(format!("operator OAuth profile `{name}` for MCP server `{}` is not configured on this worker", row.name))
        })?),
        None => None,
    };
    let token_endpoint_raw = profile
        .and_then(|p| p.token_endpoint.as_ref().map(ToString::to_string))
        .or_else(|| meta.token_endpoint.clone())
        .ok_or_else(|| {
            non_retryable(format!(
                "MCP server `{}` has no token endpoint for refresh",
                row.name
            ))
        })?;
    let token_endpoint = McpEndpointUrl::parse(&token_endpoint_raw)
        .map_err(|e| non_retryable(format!("invalid token endpoint for `{}`: {e}", row.name)))?;
    let client_id = profile
        .map_or_else(|| meta.client_id.clone(), |p| Some(p.client_id.clone()))
        .ok_or_else(|| {
            non_retryable(format!(
                "MCP server `{}` has no OAuth client_id for refresh",
                row.name
            ))
        })?;
    let auth_method = profile.map_or_else(
        || {
            meta.token_endpoint_auth_method
                .as_deref()
                .and_then(|s| match s {
                    "client_secret_post" => Some(TokenEndpointAuthMethod::ClientSecretPost),
                    "client_secret_basic" => Some(TokenEndpointAuthMethod::ClientSecretBasic),
                    "none" => Some(TokenEndpointAuthMethod::None),
                    _ => None,
                })
                .unwrap_or(TokenEndpointAuthMethod::None)
        },
        |p| p.token_endpoint_auth_method,
    );
    let refresh_token = bundle.refresh_token.clone().ok_or_else(|| {
        non_retryable(format!(
            "MCP server `{}` token expired with no refresh token; relogin required",
            row.name
        ))
    })?;
    Ok(McpTokenRefreshRequest {
        token_endpoint,
        client_id,
        client_secret: profile.and_then(|p| p.client_secret.clone()),
        token_endpoint_auth_method: auth_method,
        refresh_token,
        resource: meta.resource.clone().unwrap_or_default(),
    })
}

/// Outcome of a contender wait: either a usable offer, or the refresh
/// lease is free again and the caller should go back to claiming it (#523).
pub(super) enum ContenderOutcome {
    Offer(McpServerGrantOffer),
    RetryClaim,
}

/// Unified contender/fenced-out path: re-read, re-verify, use fresh token if
/// present, else wait out the refresh lease. The wait budget is the lease
/// expiry (from `refresh_lease_until`, falling back to the lease TTL) plus a
/// grace, so a step whose lease holder crashed does not burn all its retries
/// before the lease expires --- its next attempt can re-claim the lease.
/// Only after that budget is a retryable failure returned. But when the
/// re-read row has no live lease at all, waiting cannot help: the
/// refresher gave up and released it (#193), so return `RetryClaim` at
/// once instead of polling for the full budget.
pub(super) async fn contender_wait(
    deps: &McpExecutionDeps,
    tenant_id: Uuid,
    snap: &RunMcpServerSnapshotEntry,
    allowed: Option<Vec<String>>,
    now: DateTime<Utc>,
    step_timeout: Duration,
) -> Result<ContenderOutcome, HarnessError> {
    let started = Instant::now();
    let mut tick: u64 = 0;
    // Derive the budget from the re-read row's lease expiry when present;
    // every iteration so a renewed lease extends the wait.
    let mut budget = Duration::from_secs(LEASE_TTL_SECS.unsigned_abs()) + LEASE_EXPIRY_GRACE;
    loop {
        let row = deps
            .store
            .load_execution_mcp_server(tenant_id, snap.mcp_server_id)
            .await
            .map_err(|e| e.as_harness_error("failed to re-read MCP server"))?
            .ok_or_else(|| non_retryable(format!("MCP server `{}` was deleted", snap.name)))?;
        verify_identity(&row, snap)?;
        if is_fresh(&row, now) {
            let bundle = open_bundle(deps, tenant_id, &row)?;
            warn_ttl(&row, now, step_timeout);
            return Ok(ContenderOutcome::Offer(offer(
                &row,
                allowed,
                Some(bundle.access_token),
            )));
        }
        let lease_live = row
            .refresh_lease_until
            .is_some_and(|lease_until| lease_until > now);
        if !lease_live && is_expiring(&row, now) {
            return Ok(ContenderOutcome::RetryClaim);
        }
        if let Some(lease_until) = row.refresh_lease_until
            && lease_until > now
        {
            let remaining = lease_until.signed_duration_since(now);
            if let Ok(remaining) = remaining.to_std() {
                budget = remaining + LEASE_EXPIRY_GRACE;
            }
        }
        if started.elapsed() >= budget {
            return Err(retryable(format!(
                "MCP server `{}` token still expiring after contender wait; another worker may be refreshing",
                snap.name
            )));
        }
        tick += 1;
        let jitter_ms = 50 + (tick.wrapping_mul(37) % 100);
        sleep(Duration::from_millis(jitter_ms.min(200))).await;
    }
}
