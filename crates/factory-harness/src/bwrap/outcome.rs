use super::capture::CapturedOutput;
use super::launch_err;
use super::publish::{Publication, Published};
use super::session::{ProxySession, proxy_known_cost};
use crate::git::RemoteGuard;
use crate::path::read_bounded_artifact;
use crate::proxy::{GrantUsageSnapshot, Provider, reconcile_task_cost, redact_bytes};
use factory_core::error::HarnessError;
use factory_core::forge::ForgeTaskApi;
use factory_core::model::{CostUsd, HarnessRequest, MAX_ARTIFACT_BYTES, TaskOutcome};
use factory_core::trace::TraceSink;
use std::path::Path;
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Inputs for [`finish_after_capture`], grouped so the post-capture
/// helper does not exceed the argument-count lint.
pub(super) struct PostCapture<'a> {
    pub(super) req: &'a HarnessRequest,
    pub(super) workspace_dir: &'a Path,
    pub(super) out_dir: &'a Path,
    pub(super) remote_guard: &'a RemoteGuard,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
    pub(super) forge: Option<&'a Arc<dyn ForgeTaskApi>>,
    pub(super) captured: CapturedOutput,
    pub(super) session: &'a ProxySession,
    pub(super) trace: &'a TraceSink,
}

/// Post-capture finish for `execute_inner`: cost reconciliation,
/// artifact collection, publication, and provider-cost attribution. Every
/// failure carries the observed spend, including a publication cancelled
/// midway.
pub(super) async fn finish_after_capture(
    params: PostCapture<'_>,
) -> Result<TaskOutcome, HarnessError> {
    let PostCapture {
        req,
        workspace_dir,
        out_dir,
        remote_guard,
        deadline,
        cancel,
        forge,
        captured,
        session,
        trace,
    } = params;
    let cost_usd = reconcile_and_log_cost(req, captured.usage_snapshot.as_ref(), captured.omp_cost);
    let delivered = async {
        if captured.exit_code != 0 {
            return Ok((Vec::new(), Published::default()));
        }
        let artifacts = collect_artifacts(
            out_dir,
            &req.expected_output_artifacts,
            &session.redaction_secrets,
        )
        .await?;
        let publication = Publication {
            req,
            workspace_dir,
            forge,
            remote_guard,
            trace,
        };
        let published = publication.run(deadline, cancel).await?;
        Ok((artifacts, published))
    }
    .await;
    // The sandboxed command has already run before `finish_after_capture`,
    // so every post-capture failure (artifact timeout, token mint failure,
    // commit_author failure, cancellation, etc.) must carry
    // `side_effect_started` (#429).
    let (collected_artifacts, published) = delivered.map_err(|e| {
        with_grant_spend(e, captured.usage_snapshot.as_ref(), session).with_side_effect_started()
    })?;

    let mut outcome = TaskOutcome {
        exit_code: captured.exit_code,
        stdout: captured.stdout,
        stderr: captured.stderr,
        cost_usd,
        structured_output: captured.structured_output,
        collected_artifacts,
        published_revision: published.revision,
        change_request_url: published.change_request_url,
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

/// Attaches the spend in the final grant snapshot to `error`, aggregate and
/// per-connection together, so a failed task debits the run budget and the
/// connection ledger alike.
pub(super) fn with_grant_spend(
    error: HarnessError,
    usage_snapshot: Option<&GrantUsageSnapshot>,
    session: &ProxySession,
) -> HarnessError {
    error.with_observed_spend(
        proxy_known_cost(usage_snapshot),
        provider_debits(usage_snapshot, &session.scoped_connections),
    )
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
        .map_err(|_| launch_err("artifact collection timed out", true))?
        .map_err(|e| launch_err(format!("artifact collection task failed: {e}"), true))??;
    Ok(artifacts)
}

#[cfg(test)]
mod tests {
    use super::{PostCapture, finish_after_capture, provider_debits};
    use crate::bwrap::capture::CapturedOutput;
    use crate::bwrap::repo_token::tests::SlowMintForge;
    use crate::bwrap::session::ProxySession;
    use crate::git::RemoteGuard;
    use crate::proxy::{GrantUsageSnapshot, Provider, TokenUsage};
    use factory_core::error::HarnessErrorKind;
    use factory_core::forge::{ForgeTaskApi, RepositoryGrant};
    use factory_core::model::{
        CostUsd, HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode,
    };
    use std::sync::Arc;

    fn anthropic_snapshot(cost: CostUsd) -> GrantUsageSnapshot {
        GrantUsageSnapshot {
            requests: 1,
            in_flight: 0,
            reported_cost_usd: cost,
            known_cost_usd: cost,
            known_cost_by_provider: Provider::ALL.map(|p| {
                if p == Provider::Anthropic {
                    cost
                } else {
                    CostUsd::ZERO
                }
            }),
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
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_publication_carries_spend_and_revokes_its_late_token() {
        let connection = uuid::Uuid::from_u128(1);
        let cost = CostUsd::try_from_micros(42_000).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let forge = Arc::new(SlowMintForge::default());
        let api: Arc<dyn ForgeTaskApi> = forge.clone();
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            tenant_id: uuid::Uuid::nil(),
            external_id: factory_core::ids::ExternalExecutionId::parse("cancel-test").unwrap(),
            repo_url: "https://github.com/acme/app".to_owned(),
            repository: Some(RepositoryGrant {
                host: "github.com".to_owned(),
                installation_id: 1,
                forge_repository_id: 1,
                owner: "acme".to_owned(),
                name: "app".to_owned(),
            }),
            requested_by: "alice".to_owned(),
            work_origin: None,
            base_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::GitPublish,
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: Some("refs/heads/factory/test".to_owned()),
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };

        let error = finish_after_capture(PostCapture {
            req: &req,
            workspace_dir: dir.path(),
            out_dir: dir.path(),
            remote_guard: &RemoteGuard::default(),
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            cancel: &forge.on_mint,
            forge: Some(&api),
            captured: CapturedOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                omp_cost: None,
                structured_output: None,
                usage_snapshot: Some(anthropic_snapshot(cost)),
            },
            trace: &factory_core::trace::TraceSink::discard(),
            session: &ProxySession {
                token_guard: None,
                redaction_secrets: Vec::new(),
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
                proxy_socket_host_path: None,
                scoped_providers: vec![Provider::Anthropic],
                scoped_connections: vec![(Provider::Anthropic, Some(connection))],
            },
        })
        .await
        .err()
        .unwrap();

        assert!(matches!(error.kind, HarnessErrorKind::Cancelled));
        assert!(error.side_effect_started);
        assert_eq!(error.observed_cost_usd(), Some(cost));
        assert_eq!(error.observed_llm_debits(), [(connection, cost)]);
        assert_eq!(*forge.revoked.lock().unwrap(), ["minted"]);
    }

    #[derive(Debug)]
    struct AlwaysTransientMintForge;

    #[async_trait::async_trait]
    impl ForgeTaskApi for AlwaysTransientMintForge {
        async fn mint_token(
            &self,
            _grant: &RepositoryGrant,
            _scope: factory_core::forge::TokenScope,
        ) -> Result<factory_core::forge::ForgeToken, factory_core::forge::ForgeError> {
            Err(factory_core::forge::ForgeError::Api)
        }
        async fn revoke_token(&self, _token: &factory_core::forge::ForgeToken) {}
        async fn commit_author(
            &self,
            _token: Option<&factory_core::forge::ForgeToken>,
        ) -> Result<factory_core::forge::CommitAuthor, factory_core::forge::ForgeError> {
            unreachable!()
        }
        async fn create_change_request(
            &self,
            _token: &factory_core::forge::ForgeToken,
            _grant: &RepositoryGrant,
            _input: &factory_core::forge::ChangeRequestInput,
            _trailer: &str,
        ) -> Result<factory_core::forge::ChangeRequestRef, factory_core::forge::ForgeError>
        {
            unreachable!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn finish_after_capture_marks_publish_token_failure_as_side_effect_started() {
        let dir = tempfile::tempdir().unwrap();
        let api: Arc<dyn ForgeTaskApi> = Arc::new(AlwaysTransientMintForge);
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            tenant_id: uuid::Uuid::nil(),
            external_id: factory_core::ids::ExternalExecutionId::parse("mint-fail-test").unwrap(),
            repo_url: "https://github.com/acme/app".to_owned(),
            repository: Some(RepositoryGrant {
                host: "github.com".to_owned(),
                installation_id: 1,
                forge_repository_id: 1,
                owner: "acme".to_owned(),
                name: "app".to_owned(),
            }),
            requested_by: "alice".to_owned(),
            work_origin: None,
            base_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_commit: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            input_ref: None,
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::Command {
                argv: vec!["true".to_owned()],
                env: std::collections::BTreeMap::new(),
                max_output_bytes: factory_core::model::OutputByteLimit::try_new(1024).unwrap(),
            },
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: Some("refs/heads/factory/test".to_owned()),
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };

        let error = finish_after_capture(PostCapture {
            req: &req,
            workspace_dir: dir.path(),
            out_dir: dir.path(),
            remote_guard: &RemoteGuard::default(),
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            cancel: &tokio_util::sync::CancellationToken::new(),
            forge: Some(&api),
            captured: CapturedOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                omp_cost: None,
                structured_output: None,
                usage_snapshot: None,
            },
            trace: &factory_core::trace::TraceSink::discard(),
            session: &ProxySession {
                token_guard: None,
                redaction_secrets: Vec::new(),
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
                proxy_socket_host_path: None,
                scoped_providers: Vec::new(),
                scoped_connections: Vec::new(),
            },
        })
        .await
        .err()
        .unwrap();

        assert!(matches!(
            error.kind,
            HarnessErrorKind::LaunchFailed {
                retryable: true,
                ..
            }
        ));
        assert!(error.side_effect_started);
    }

    #[test]
    fn provider_debits_bill_the_grant_bound_connection_not_a_duplicate_offer() {
        // Issue #83: grant minting keeps the first offer per provider, so
        // attribution must debit that same connection — never a later
        // duplicate. `scoped_connections` is built from the minted grant
        // configs, encoding exactly that choice.
        let first = uuid::Uuid::from_u128(1);
        let duplicate = uuid::Uuid::from_u128(2);
        let cost = CostUsd::try_from_micros(42_000).unwrap();
        let snapshot = anthropic_snapshot(cost);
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
