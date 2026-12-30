//! Task-start MCP resolution & generation-fenced OAuth refresh (#106).
//! Fail-closed: snapshot drift, disabled/deleted servers, decrypt failure,
//! expired-without-refresh and rejected refresh are non-retryable; backend,
//! transient refresh and contender-wait expiry are retryable. Secrets never
//! enter audit refs, errors, or logs.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;
use uuid::Uuid;

use self::refresh::LeasedRefresh;
use super::WorkerDeps;
use crate::error::HarnessError;
use crate::llm_crypto::{SecretDecryptionRing, canonical_mcp_aad};
use crate::mcp::{
    McpAuthMode, McpEndpointUrl, McpExecutionStore, McpOAuthSecretBundle, McpServerGrantOffer,
    McpServerRecord, ResolvedMcpServerRef, RunMcpServerSnapshotEntry, effective_step_allowed_tools,
};
use crate::mcp_oauth::{
    McpTokenRefreshRequest, McpTokenRefresher, OperatorOAuthClientRegistry, TokenEndpointAuthMethod,
};
use crate::model::{ClaimedTask, HarnessCommand, HarnessRequest, TaskAttempt};

mod refresh;

const REFRESH_WINDOW_SECS: i64 = 60;
const LEASE_TTL_SECS: i64 = 30;
/// Grace added past the refresh-lease expiry before a contender gives up, so
/// its next attempt is guaranteed to start after the lease can be re-claimed.
const LEASE_EXPIRY_GRACE: Duration = Duration::from_secs(2);

pub(crate) struct McpExecutionDeps {
    store: Arc<dyn McpExecutionStore>,
    ring: Option<Arc<SecretDecryptionRing>>,
    refresher: Option<Arc<dyn McpTokenRefresher>>,
    operator_clients: Arc<OperatorOAuthClientRegistry>,
}

impl McpExecutionDeps {
    pub(super) fn new(
        store: Arc<dyn McpExecutionStore>,
        ring: Option<Arc<SecretDecryptionRing>>,
        refresher: Option<Arc<dyn McpTokenRefresher>>,
        operator_clients: Arc<OperatorOAuthClientRegistry>,
    ) -> Self {
        Self {
            store,
            ring,
            refresher,
            operator_clients,
        }
    }
}

fn non_retryable(message: String) -> HarnessError {
    HarnessError::launch_failed(message, false)
}

fn retryable(message: String) -> HarnessError {
    HarnessError::launch_failed(message, true)
}

fn verify_identity(
    row: &McpServerRecord,
    snap: &RunMcpServerSnapshotEntry,
) -> Result<(), HarnessError> {
    let drift = |what: &str| {
        non_retryable(format!(
            "MCP server `{}` {what} drifted from run snapshot",
            snap.name
        ))
    };
    if !row.enabled {
        return Err(non_retryable(format!(
            "MCP server `{}` is disabled",
            snap.name
        )));
    }
    if row.name.as_str() != snap.name {
        return Err(drift("name"));
    }
    if row.endpoint_url != snap.endpoint_url {
        return Err(drift("endpoint"));
    }
    if row.transport != snap.transport {
        return Err(drift("transport"));
    }
    if row.auth_mode != snap.auth_mode {
        return Err(drift("auth_mode"));
    }
    if row.connected_by_user_id != snap.connected_by_user_id {
        return Err(drift("connected_by identity"));
    }
    let (client_id, resource) = match &row.oauth_metadata {
        Some(m) => (m.client_id.clone(), m.resource.clone()),
        None => (None, None),
    };
    if client_id != snap.oauth_client_id {
        return Err(drift("oauth client_id"));
    }
    if resource != snap.oauth_resource {
        return Err(drift("oauth resource"));
    }
    Ok(())
}

fn is_expiring(row: &McpServerRecord, now: DateTime<Utc>) -> bool {
    // No stored expiry with a refresh token (stored before missing
    // `expires_in` got a conservative default at issuance): treat as
    // expiring so the refresh token is actually used.
    row.token_expires_at.is_none() && row.has_refresh_token
        || row
            .token_expires_at
            .is_some_and(|e| e <= now + chrono::Duration::seconds(REFRESH_WINDOW_SECS))
}
fn is_fresh(row: &McpServerRecord, now: DateTime<Utc>) -> bool {
    match row.token_expires_at {
        // Mirrors `is_expiring`: no stored expiry with a refresh token is
        // not known-fresh.
        None => !row.has_refresh_token,
        Some(e) => e > now + chrono::Duration::seconds(REFRESH_WINDOW_SECS),
    }
}

fn open_bundle(
    deps: &McpExecutionDeps,
    tenant_id: Uuid,
    row: &McpServerRecord,
) -> Result<McpOAuthSecretBundle, HarnessError> {
    let (Some(secret), Some(key_id)) = (&row.secret_encrypted, &row.key_id) else {
        return Err(non_retryable(format!(
            "MCP server `{}` is not connected (no stored OAuth tokens)",
            row.name
        )));
    };
    let Some(ring) = &deps.ring else {
        return Err(non_retryable(format!(
            "MCP server `{}` requires OAuth but worker has no decryption ring",
            row.name
        )));
    };
    let aad = canonical_mcp_aad(
        tenant_id,
        row.id.as_uuid(),
        row.auth_mode.as_db_str(),
        key_id,
    );
    let plain = ring.open(key_id, secret, &aad).map_err(|e| {
        non_retryable(format!(
            "failed to decrypt MCP tokens for `{}`: {e}",
            row.name
        ))
    })?;
    McpOAuthSecretBundle::from_json_bytes(plain.expose_secret()).map_err(|e| {
        non_retryable(format!(
            "stored MCP token bundle for `{}` is malformed: {e}",
            row.name
        ))
    })
}

fn warn_ttl(row: &McpServerRecord, now: DateTime<Utc>, step_timeout: Duration) {
    if let Some(exp) = row.token_expires_at {
        let remaining = exp.signed_duration_since(now);
        if remaining.to_std().is_ok_and(|r| r < step_timeout) {
            warn!(server = %row.name, remaining_secs = remaining.num_seconds(),
                step_timeout_secs = step_timeout.as_secs(),
                "MCP access token expires before step timeout; mid-task 401s possible");
        }
    }
}

fn offer(
    row: &McpServerRecord,
    allowed: Option<Vec<String>>,
    token: Option<SecretString>,
) -> McpServerGrantOffer {
    McpServerGrantOffer {
        mcp_server_id: row.id,
        name: row.name.to_string(),
        transport: row.transport,
        endpoint_url: row.endpoint_url.clone(),
        auth_mode: row.auth_mode,
        connected_by_user_id: row.connected_by_user_id,
        allowed_tools: allowed,
        access_token: token,
    }
}

fn build_refresh_request(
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
enum ContenderOutcome {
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
async fn contender_wait(
    deps: &McpExecutionDeps,
    tenant_id: Uuid,
    snap: &RunMcpServerSnapshotEntry,
    allowed: Option<Vec<String>>,
    now: DateTime<Utc>,
    step_timeout: Duration,
) -> Result<ContenderOutcome, HarnessError> {
    let started = tokio::time::Instant::now();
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
        tokio::time::sleep(Duration::from_millis(jitter_ms.min(200))).await;
    }
}

async fn resolve_one(
    deps: &McpExecutionDeps,
    tenant_id: Uuid,
    snap: &RunMcpServerSnapshotEntry,
    allowed: Option<Vec<String>>,
    now: DateTime<Utc>,
    step_timeout: Duration,
) -> Result<McpServerGrantOffer, HarnessError> {
    let mut row = deps
        .store
        .load_execution_mcp_server(tenant_id, snap.mcp_server_id)
        .await
        .map_err(|e| e.as_harness_error("failed to load MCP server"))?
        .ok_or_else(|| {
            non_retryable(format!("MCP server `{}` is missing or deleted", snap.name))
        })?;
    verify_identity(&row, snap)?;
    match row.auth_mode {
        McpAuthMode::None => Ok(offer(&row, allowed, None)),
        McpAuthMode::OAuth2 => {
            let bundle = open_bundle(deps, tenant_id, &row)?;
            if !is_expiring(&row, now) {
                warn_ttl(&row, now, step_timeout);
                return Ok(offer(&row, allowed, Some(bundle.access_token)));
            }
            if bundle.refresh_token.is_none() || !row.has_refresh_token {
                return Err(non_retryable(format!(
                    "MCP server `{}` token expired with no refresh token; relogin required",
                    snap.name
                )));
            }
            // Local configuration problems must surface before the lease is claimed.
            let Some(refresher) = &deps.refresher else {
                return Err(non_retryable(format!(
                    "MCP server `{}` requires token refresh but worker has no refresher",
                    snap.name
                )));
            };
            let req = build_refresh_request(deps, &row, &bundle)?;
            // Loop back to the claim when a contender wait finds the
            // lease free again: the previous refresher gave up and
            // released it, so this attempt can claim it at once (#523).
            loop {
                // Taken before the claim, so it never outlives the lease in the store.
                let deadline = tokio::time::Instant::now()
                    + Duration::from_secs(LEASE_TTL_SECS.unsigned_abs());
                let lease = deps
                    .store
                    .try_claim_oauth_refresh_lease(
                        tenant_id,
                        row.id,
                        row.token_generation,
                        LEASE_TTL_SECS,
                    )
                    .await
                    .map_err(|e| e.as_harness_error("failed to claim MCP refresh lease"))?;
                let Some(lease_until) = lease else {
                    match contender_wait(deps, tenant_id, snap, allowed.clone(), now, step_timeout)
                        .await?
                    {
                        ContenderOutcome::Offer(offer) => return Ok(offer),
                        ContenderOutcome::RetryClaim => continue,
                    }
                };
                let leased = LeasedRefresh {
                    deps,
                    tenant_id,
                    row: &row,
                    lease_until,
                    deadline,
                };
                let Some(token) = leased.run(refresher.as_ref(), &req).await? else {
                    match contender_wait(deps, tenant_id, snap, allowed.clone(), now, step_timeout)
                        .await?
                    {
                        ContenderOutcome::Offer(offer) => return Ok(offer),
                        ContenderOutcome::RetryClaim => continue,
                    }
                };
                row.token_expires_at = token.expires_at;
                warn_ttl(&row, now, step_timeout);
                return Ok(offer(&row, allowed, Some(token.access_token)));
            }
        }
    }
}

pub(super) async fn resolve_mcp_offers(
    deps: &McpExecutionDeps,
    tenant_id: Uuid,
    run_id: crate::ids::RunId,
    step_refs: &[factory_dsl::McpServerRef],
    now: DateTime<Utc>,
    step_timeout: Duration,
) -> Result<Vec<McpServerGrantOffer>, HarnessError> {
    let snapshot = deps
        .store
        .load_run_mcp_servers(tenant_id, run_id)
        .await
        .map_err(|e| e.as_harness_error("failed to load run MCP snapshot"))?;
    let mut offers = Vec::with_capacity(step_refs.len());
    for step in step_refs {
        let snap = snapshot
            .iter()
            .find(|s| s.name == step.name())
            .ok_or_else(|| {
                non_retryable(format!(
                    "MCP server `{}` is not in the run snapshot (not bound to this workflow/run)",
                    step.name()
                ))
            })?;
        let allowed = effective_step_allowed_tools(
            snap.binding_allowed_tools.as_deref(),
            step.allowed_tools(),
        )
        .map_err(|e| non_retryable(e.to_string()))?;
        offers.push(resolve_one(deps, tenant_id, snap, allowed, now, step_timeout).await?);
    }
    Ok(offers)
}

/// Worker entry: resolves MCP servers for an `OmpYolo` task, fills
/// `req.mcp_servers` with grant offers, and records audit refs
/// (names/allowlist only, never credentials). Returns the launch error, if any.
pub(super) async fn resolve_and_record_task_mcp_servers(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    attempt: &TaskAttempt,
    req: &mut HarnessRequest,
    step_timeout: Duration,
) -> Result<(), HarnessError> {
    let HarnessCommand::OmpYolo { mcp_servers, .. } = &req.command else {
        return Ok(());
    };
    if mcp_servers.is_empty() {
        return Ok(());
    }
    let step_refs = mcp_servers.clone();
    let Some(mcp) = &deps.mcp else {
        return Err(non_retryable(
            "task requests MCP servers but worker has no MCP execution deps configured".to_owned(),
        ));
    };
    let offers = match resolve_mcp_offers(
        mcp,
        claimed.tenant_id,
        claimed.run.id,
        &step_refs,
        deps.clock.now(),
        step_timeout,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => return Err(e),
    };
    let refs: Vec<ResolvedMcpServerRef> = offers
        .iter()
        .map(|o| ResolvedMcpServerRef {
            name: o.name.clone(),
            mcp_server_id: o.mcp_server_id,
            transport: o.transport,
            endpoint_url: o.endpoint_url.clone(),
            connected_by_user_id: o.connected_by_user_id,
            allowed_tools: o.allowed_tools.clone(),
        })
        .collect();
    if let Err(e) = deps
        .store
        .record_attempt_mcp_servers(attempt.id, &super::commit::claimed_fence(claimed), &refs)
        .await
    {
        return Err(HarnessError::launch_failed(
            format!("failed to record attempt MCP servers: {e}"),
            e.is_transient(),
        ));
    }
    req.mcp_servers = offers;
    Ok(())
}

#[cfg(test)]
mod tests;
