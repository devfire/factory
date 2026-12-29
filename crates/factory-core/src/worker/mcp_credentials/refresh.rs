//! The part of an OAuth refresh that runs while holding the refresh lease.
//! Once the provider has answered, the stored refresh token may already be
//! spent, so the commit is retried for as long as the lease protects it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use tokio::time::{Instant, sleep, timeout_at};
use tracing::warn;
use uuid::Uuid;

use super::{McpExecutionDeps, non_retryable, retryable};
use crate::error::{HarnessError, McpStoreError, StoreError};
use crate::llm_crypto::canonical_mcp_aad;
use crate::mcp::{McpOAuthSecretBundle, McpServerRecord};
use crate::mcp_oauth::{McpRefreshError, McpTokenRefreshRequest, McpTokenRefresher};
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
                    .map_err(|e| {
                        StoreError::from(e).as_harness_error("failed to record MCP refresh failure")
                    })?;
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
            .map_err(|e| {
                StoreError::from(e).as_harness_error("failed to commit refreshed MCP tokens")
            })?;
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
