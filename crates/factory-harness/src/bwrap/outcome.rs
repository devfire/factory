use super::capture::CapturedOutput;
use super::session::ProxySession;
use super::{cancellable, launch_err};
use crate::forge::{GitAuth, HttpForgeBroker};
use crate::git::{self, RemoteGuard};
use crate::path::read_bounded_artifact;
use crate::proxy::{Provider, reconcile_task_cost, redact_bytes};
use factory_core::error::HarnessError;
use factory_core::forge::ForgeBroker as _;
use factory_core::model::PublishedRevision;
use factory_core::model::{
    CostUsd, HarnessRequest, MAX_ARTIFACT_BYTES, TaskOutcome, WorkspaceMode,
};
use std::path::Path;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Inputs for [`finish_after_capture`], grouped so the post-capture
/// helper does not exceed the argument-count lint.
pub(super) struct PostCapture<'a> {
    pub(super) req: &'a HarnessRequest,
    pub(super) workspace_dir: &'a Path,
    pub(super) out_dir: &'a Path,
    pub(super) git_auth: Option<&'a GitAuth>,
    pub(super) remote_guard: &'a RemoteGuard,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
    pub(super) forge: Option<&'a HttpForgeBroker>,
    pub(super) captured: CapturedOutput,
    pub(super) session: &'a ProxySession,
}

/// Post-capture finish for `execute_inner`: cost reconciliation,
/// artifact collection, worktree publication, change-request
/// creation, and provider-cost attribution. Every post-capture
/// failure path carries the per-connection spend computed here.
pub(super) async fn finish_after_capture(
    params: PostCapture<'_>,
) -> Result<TaskOutcome, HarnessError> {
    let PostCapture {
        req,
        workspace_dir,
        out_dir,
        git_auth,
        remote_guard,
        deadline,
        cancel,
        forge,
        captured,
        session,
    } = params;
    let cost_usd = reconcile_and_log_cost(req, captured.usage_snapshot.as_ref(), captured.omp_cost);
    // Per-connection spend for every post-capture failure path
    // (issue #83): computed once from the final snapshot and the
    // grant-bound connections, then attached to any error below.
    let llm_debits = provider_debits(
        captured.usage_snapshot.as_ref(),
        &session.scoped_connections,
    );

    let collected_artifacts = if captured.exit_code == 0 {
        collect_artifacts(
            out_dir,
            &req.expected_output_artifacts,
            &session.redaction_secrets,
            captured.proxy_cost,
            llm_debits.clone(),
        )
        .await?
    } else {
        Vec::new()
    };

    let published_revision = cancellable(
        maybe_publish_worktree(
            workspace_dir,
            req,
            captured.exit_code,
            git_auth,
            remote_guard,
            captured.proxy_cost,
        ),
        deadline,
        cancel,
    )
    .await
    .map_err(|e| e.with_llm_debits(llm_debits.clone()))?;

    let change_request_url = cancellable(
        maybe_create_change_request(forge, req, captured.exit_code, captured.proxy_cost),
        deadline,
        cancel,
    )
    .await
    .map_err(|e| e.with_llm_debits(llm_debits.clone()))?;

    let mut outcome = TaskOutcome {
        exit_code: captured.exit_code,
        stdout: captured.stdout,
        stderr: captured.stderr,
        cost_usd,
        structured_output: captured.structured_output,
        collected_artifacts,
        published_revision,
        change_request_url,
        llm_provider_costs: Vec::new(),
        llm_provider_id: None,
    };
    attribute_provider_costs(
        captured.usage_snapshot.as_ref(),
        &session.scoped_providers,
        &session.scoped_connections,
        &mut outcome,
    );
    Ok(outcome)
}

pub(super) fn reconcile_and_log_cost(
    req: &HarnessRequest,
    usage_snapshot: Option<&crate::proxy::GrantUsageSnapshot>,
    omp_cost: Option<CostUsd>,
) -> Option<CostUsd> {
    match usage_snapshot {
        Some(usage) => {
            tracing::info!(
                run_id = %req.run_id,
                task_id = %req.task_id,
                proxy_requests = usage.requests,
                proxy_input_tokens = usage.tokens.input_tokens,
                proxy_output_tokens = usage.tokens.output_tokens,
                proxy_known_cost_micros = usage.known_cost_usd.as_micros(),
                proxy_cost_authoritative = usage.cost_authoritative,
                "credential proxy grant usage at task end"
            );
            reconcile_task_cost(usage, omp_cost)
        }
        None => omp_cost,
    }
}

pub(super) async fn maybe_publish_worktree(
    workspace_dir: &Path,
    req: &HarnessRequest,
    exit_code: i32,
    git_auth: Option<&GitAuth>,
    remote_guard: &RemoteGuard,
    proxy_cost: Option<CostUsd>,
) -> Result<Option<PublishedRevision>, HarnessError> {
    if exit_code != 0 || !matches!(req.workspace_mode, WorkspaceMode::WritableWorktree) {
        return Ok(None);
    }
    let Some(target_ref) = &req.publish_revision_ref else {
        return Ok(None);
    };
    let commit = git::publish_revision(
        workspace_dir,
        &req.repo_url,
        target_ref,
        &format!("factory: run {} task {}", req.run_id, req.task_id),
        git_auth,
        remote_guard,
    )
    .await
    .map_err(|e| e.with_observed_cost(proxy_cost))?;
    Ok(Some(PublishedRevision {
        revision_ref: target_ref.clone(),
        commit,
    }))
}

/// Per-connection spend attribution (issue #52 Phase 2): env-global
/// providers have no connection and are never attributed. The
/// provider→connection binding comes from the resolved grant configs
/// (`scoped_connections`), not from re-deriving a map over the request's
/// offers — so a duplicate offer bills the connection whose credential
/// was actually minted (issue #83: the old `HashMap::collect` kept the
/// *last* offer while grant minting kept the *first*).
pub(super) fn provider_debits(
    usage_snapshot: Option<&crate::proxy::GrantUsageSnapshot>,
    scoped_connections: &[(Provider, Option<uuid::Uuid>)],
) -> Vec<(uuid::Uuid, CostUsd)> {
    let Some(usage) = usage_snapshot else {
        return Vec::new();
    };
    Provider::ALL
        .iter()
        .zip(usage.known_cost_by_provider)
        .filter_map(|(provider, cost)| {
            if cost.is_zero() {
                None
            } else {
                scoped_connections
                    .iter()
                    .find(|(p, _)| p == provider)
                    .and_then(|(_, conn)| *conn)
                    .map(|id| (id, cost))
            }
        })
        .collect()
}

pub(super) fn attribute_provider_costs(
    usage_snapshot: Option<&crate::proxy::GrantUsageSnapshot>,
    scoped_providers: &[Provider],
    scoped_connections: &[(Provider, Option<uuid::Uuid>)],
    outcome: &mut TaskOutcome,
) {
    outcome.llm_provider_costs = provider_debits(usage_snapshot, scoped_connections);
    outcome.llm_provider_id = match scoped_providers {
        [only] => scoped_connections
            .iter()
            .find(|(p, _)| p == only)
            .and_then(|(_, conn)| *conn),
        _ => None,
    };
}

pub(super) async fn collect_artifacts(
    out_dir: &Path,
    expected_output_artifacts: &[factory_core::ids::RelativeArtifactPath],
    redaction_secrets: &[String],
    proxy_cost: Option<CostUsd>,
    llm_debits: Vec<(uuid::Uuid, CostUsd)>,
) -> Result<Vec<(factory_core::ids::RelativeArtifactPath, Vec<u8>)>, HarnessError> {
    let out_dir = out_dir.to_path_buf();
    let rel_paths = expected_output_artifacts.to_vec();
    let secrets = redaction_secrets.to_vec();
    let collected = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(rel_paths.len());
        for rel in &rel_paths {
            let bytes = read_bounded_artifact(&out_dir, rel, MAX_ARTIFACT_BYTES)?;
            // Byte-slice redaction: binary artifacts pass through unchanged
            // except for secret byte sequences (no UTF-8 lossy corruption).
            let redacted = redact_bytes(&bytes, &secrets);
            // Redaction can expand (short secret -> `[REDACTED]`): re-check
            // the cap post-redaction instead of persisting oversize bytes.
            if redacted.len() > MAX_ARTIFACT_BYTES {
                return Err(factory_core::error::DomainError::ArtifactTooLarge {
                    path: rel.as_str().clone(),
                    max_bytes: MAX_ARTIFACT_BYTES,
                });
            }
            out.push((rel.clone(), redacted));
        }
        Ok::<_, factory_core::error::DomainError>(out)
    });
    let artifacts = tokio::time::timeout(std::time::Duration::from_secs(30), collected)
        .await
        .map_err(|_| {
            launch_err("artifact collection timed out", true)
                .with_observed_spend(proxy_cost, llm_debits.clone())
        })?
        .map_err(|e| {
            launch_err(format!("artifact collection task failed: {e}"), true)
                .with_observed_spend(proxy_cost, llm_debits.clone())
        })?
        .map_err(|e| HarnessError::from(e).with_observed_spend(proxy_cost, llm_debits.clone()))?;
    Ok(artifacts)
}

pub(super) async fn maybe_create_change_request(
    forge: Option<&HttpForgeBroker>,
    req: &HarnessRequest,
    exit_code: i32,
    proxy_cost: Option<CostUsd>,
) -> Result<Option<String>, HarnessError> {
    if exit_code != 0 {
        return Ok(None);
    }
    let Some(input) = &req.change_request else {
        return Ok(None);
    };
    let Some(broker) = forge else {
        return Err(launch_err(
            "change request requested but no forge broker is configured",
            false,
        )
        .with_observed_cost(proxy_cost));
    };
    let target = broker.resolve_target(&req.repo_url).map_err(|e| {
        launch_err(format!("cannot resolve forge for repo_url: {e}"), false)
            .with_observed_cost(proxy_cost)
    })?;
    let created = broker
        .create_change_request(&target, input)
        .await
        .map_err(|e| {
            launch_err(
                format!("forge change-request creation failed: {e}"),
                matches!(e, factory_core::forge::ForgeError::Api),
            )
            .with_observed_cost(proxy_cost)
        })?;
    Ok(Some(created.url))
}

#[cfg(test)]
mod tests {
    use super::provider_debits;
    use crate::proxy::{GrantUsageSnapshot, Provider, TokenUsage};
    use factory_core::model::CostUsd;

    #[test]
    fn provider_debits_bill_the_grant_bound_connection_not_a_duplicate_offer() {
        // Issue #83: grant minting keeps the first offer per provider, so
        // attribution must debit that same connection — never a later
        // duplicate. `scoped_connections` is built from the minted grant
        // configs, encoding exactly that choice.
        let first = uuid::Uuid::from_u128(1);
        let duplicate = uuid::Uuid::from_u128(2);
        let cost = CostUsd::try_from_micros(42_000).unwrap();
        // Provider::ALL order: find the anthropic slot.
        let idx = Provider::ALL
            .iter()
            .position(|p| *p == Provider::Anthropic)
            .unwrap();
        let mut by_provider = [CostUsd::ZERO; 5];
        by_provider[idx] = cost;
        let snapshot = GrantUsageSnapshot {
            requests: 1,
            in_flight: 0,
            reported_cost_usd: cost,
            known_cost_usd: cost,
            known_cost_by_provider: by_provider,
            tokens: TokenUsage {
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
            },
            cost_authoritative: true,
            mcp_requests: 0,
            mcp_auth_failures: 0,
        };
        let debits = provider_debits(Some(&snapshot), &[(Provider::Anthropic, Some(first))]);
        assert_eq!(debits, vec![(first, cost)]);
        assert_ne!(debits.first().map(|(id, _)| *id), Some(duplicate));
        // Env-global grant entries (no connection) are never debited.
        let debits = provider_debits(Some(&snapshot), &[(Provider::Anthropic, None)]);
        assert_eq!(
            debits,
            [] as [(uuid::Uuid, factory_core::model::CostUsd); 0]
        );
        // No snapshot: no debits.
        assert_eq!(
            provider_debits(None, &[(Provider::Anthropic, Some(first))]),
            [] as [(uuid::Uuid, factory_core::model::CostUsd); 0]
        );
    }
}
