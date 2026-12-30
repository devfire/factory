//! Task-start tenant LLM credential resolution (issue #52 Phase 2).
//!
//! No credential cache: at task start the worker loads the rows bound to
//! the run's workflow (or snapshotted onto an inline run) from Postgres,
//! drops expired/disabled/ceiling-exhausted rows, decrypts the rest via
//! [`CredentialSource`] into per-task offers, and clamps the task budget
//! to the smallest remaining spend ceiling among in-scope connections.
//! Transient resolution failures (DB backend errors, STS transport /
//! timeout / 429 / 5xx) are retryable (schedule a retry); decrypt and
//! config failures are non-retryable and fail the task closed.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::error::HarnessError;
use crate::ids::AttemptId;
use crate::llm_crypto::SecretDecryptionRing;
use crate::llm_enrollment::{CredentialMaterial, CredentialSource, StoredSecretCredentialSource};
use crate::llm_provider::{LlmProviderConnection, LlmProviderStore};
use crate::model::{ClaimedTask, CostUsd, LlmCredentialOffer};

/// Execution-plane LLM dependencies (store + decryptor), present only
/// when the worker holds a decryption ring. Without it, no stored-secret
/// connection resolves and tasks fail closed at scope resolution.
pub(crate) struct LlmExecutionDeps {
    store: Arc<dyn LlmProviderStore>,
    source: Arc<dyn CredentialSource>,
}

impl LlmExecutionDeps {
    pub(super) fn new(
        store: Arc<dyn LlmProviderStore>,
        stored_ring: Option<Arc<SecretDecryptionRing>>,
        federated: Option<Arc<dyn crate::llm_provider::CredentialSource>>,
    ) -> Self {
        Self {
            store,
            source: Arc::new(CompositeCredentialSource {
                stored: stored_ring.map(|ring| {
                    Arc::new(StoredSecretCredentialSource::new(ring))
                        as Arc<dyn crate::llm_provider::CredentialSource>
                }),
                federated,
            }),
        }
    }

    /// Releases (settles) the spend-ceiling reservations taken for
    /// `attempt_id` (issue #524). Best-effort at the call sites that
    /// matter — pre-flight failure, post-spend cleanup — with the
    /// maintenance sweep settling anything left behind once the
    /// attempt is no longer running.
    pub(super) async fn release_reservations(&self, attempt_id: AttemptId, now: DateTime<Utc>) {
        // Best-effort: the sweep settles anything left behind once the
        // attempt is no longer running, so a failed settle is not fatal.
        drop(self.store.settle_spend_reservations(attempt_id, now).await);
    }
}

/// Dispatches resolve by connection shape: ciphertext rows decrypt via
/// the worker ring (stored-secret kinds); rows without ciphertext are
/// federation connections materialized per task (Phase 3). A missing
/// leg fails closed for that shape.
struct CompositeCredentialSource {
    stored: Option<Arc<dyn crate::llm_provider::CredentialSource>>,
    federated: Option<Arc<dyn crate::llm_provider::CredentialSource>>,
}

#[async_trait::async_trait]
impl crate::llm_provider::CredentialSource for CompositeCredentialSource {
    async fn resolve(
        &self,
        conn: &LlmProviderConnection,
    ) -> Result<crate::llm_provider::ResolvedCredential, crate::llm_provider::CredentialResolveError>
    {
        use crate::llm_provider::CredentialResolveError;
        let source = if conn.secret_encrypted.is_some() {
            self.stored.as_ref()
        } else {
            self.federated.as_ref()
        };
        match source {
            Some(source) => source.resolve(conn).await,
            None => Err(CredentialResolveError::Failed {
                reason: format!(
                    "no credential source configured for connection {} kind {}",
                    conn.id,
                    conn.kind.as_str()
                ),
            }),
        }
    }
}

fn non_retryable(message: String) -> HarnessError {
    HarnessError::launch_failed(message, false)
}

fn retryable(message: String) -> HarnessError {
    HarnessError::launch_failed(message, true)
}

fn ceiling_remaining_micros(conn: &LlmProviderConnection) -> Option<i64> {
    conn.spend_ceiling_micros_usd
        .map(|ceiling| ceiling - conn.spent_micros_usd)
}

/// Earliest expiry among the federated (STS-assumed) offers of a grant,
/// if any (issue #525). Stored-secret offers never expire here. The
/// caller caps the step deadline at this instant so a step can never
/// outlive the credentials it was issued with, even when pre-flight
/// consumed part of the session before the step clock started.
pub(super) fn min_federated_expiry(offers: &[LlmCredentialOffer]) -> Option<DateTime<Utc>> {
    offers
        .iter()
        .filter_map(|offer| match &offer.material {
            CredentialMaterial::Federated(federated) => Some(federated.expires_at),
            CredentialMaterial::ApiKey(_) => None,
        })
        .min()
}

/// Usable rows (enabled, unexpired, ceiling not exhausted) plus the grant
/// budget clamp: the minimum remaining ceiling over in-scope rows
/// (`None` = no in-scope connection carries a ceiling). A selector scopes
/// strictly by its explicit provider kind; a selector naming no provider
/// fails closed.
///
/// Provider pinning: when the workflow revision pins an exact
/// connection (`provider_ref`), only that connection is in scope and a
/// binding pointing at any other connection of the kind fails closed —
/// an admin rebinding A→B can therefore never silently bill B under an
/// A-pinned revision. When `provider_ref` is `None`, the task scopes to
/// the bound connection for the selector's explicit provider kind
/// (snapshotted onto the run at creation time for saved workflows, or
/// chosen by the submitter's `llm_provider_ids` for inline runs). The
/// `Err(String)` is the non-retryable failure message.
fn plan<'a>(
    rows: &'a [LlmProviderConnection],
    model: Option<&str>,
    provider_ref: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(Vec<&'a LlmProviderConnection>, Option<CostUsd>), String> {
    let usable: Vec<&LlmProviderConnection> = rows
        .iter()
        .filter(|conn| {
            conn.is_usable_at(now)
                && ceiling_remaining_micros(conn).is_none_or(|remaining| remaining > 0)
        })
        .collect();
    let selector_kind = match model {
        Some(model) => Some(factory_dsl::explicit_model_provider(model).ok_or_else(|| {
            format!(
                "model selector `{model}` must name an explicit provider as \
                 `<provider>/<model>` (anthropic, openai, openrouter, \
                 google/gemini, or bedrock)"
            )
        })?),
        None => None,
    };
    let scoped = if let Some(pin) = provider_ref {
        let pin_kind = factory_dsl::ast::llm_provider_ref_kind(pin)
            .ok_or_else(|| format!("malformed llm_provider_ref `{pin}`"))?;
        if let Some(kind) = selector_kind
            && kind != pin_kind
        {
            return Err(format!(
                "llm_provider_ref `{pin}` pins kind `{pin_kind}` but the model selector \
                 names provider `{kind}`"
            ));
        }
        match usable.iter().find(|conn| conn.provider_ref() == pin) {
            Some(conn) => vec![*conn],
            None => {
                return Err(if rows.iter().any(|conn| conn.provider_ref() == pin) {
                    format!(
                        "pinned llm_provider_ref `{pin}` is bound but disabled, \
                             expired, or spend-exhausted"
                    )
                } else if let Some(other) = rows.iter().find(|conn| conn.kind.as_str() == pin_kind)
                {
                    format!(
                        "workflow pins llm_provider_ref `{pin}` but is bound to `{}` \
                             (kind `{pin_kind}`); refusing to bill the rebound connection — \
                             publish a new workflow revision pinning the intended \
                             connection to switch providers",
                        other.provider_ref()
                    )
                } else {
                    format!("pinned llm_provider_ref `{pin}` is not bound to this workflow")
                });
            }
        }
    } else if let Some(kind) = selector_kind {
        // Unpinned tasks (both saved workflows using their creation-time
        // binding snapshot and inline runs using `llm_provider_ids`): only
        // connections of the named kind are in scope — never every bound
        // connection.
        let scoped: Vec<_> = usable
            .into_iter()
            .filter(|conn| conn.kind.as_str() == kind)
            .collect();
        // Fail closed (issue #83): a bound connection of the named kind
        // that is disabled/expired/spend-exhausted must not silently fall
        // back to deployment-global env keys. No bound connection of the
        // kind at all keeps the trusted-env path (single-tenant local
        // deployments), which is an explicit operator opt-in.
        if scoped.is_empty() && rows.iter().any(|conn| conn.kind.as_str() == kind) {
            return Err(format!(
                "bound LLM provider connection of kind `{kind}` is disabled, expired, or spend-exhausted; refusing to fall back to deployment-global env keys"
            ));
        }
        scoped
    } else {
        usable
    };
    let clamp = scoped
        .iter()
        .filter(|conn| selector_kind.is_none_or(|kind| conn.kind.as_str() == kind))
        .filter_map(|conn| ceiling_remaining_micros(conn))
        .min()
        .and_then(|micros| CostUsd::try_from_micros(micros).ok())
        .filter(|clamp| !clamp.is_zero());
    Ok((scoped, clamp))
}

/// Loads, filters, and decrypts the tenant credentials for one task.
/// Returns the offers plus the spend-ceiling budget clamp, if any.
///
/// On success the clamp is also reserved against every in-scope
/// ceiling-bearing connection for `attempt_id` (issue #524): parallel
/// steps sharing one connection then partition the ceiling instead of
/// each spending the whole remainder. The reservation is settled when
/// the attempt's spend is recorded, on pre-flight failure, or by the
/// maintenance sweep once the attempt is no longer running. The
/// returned clamp is the smallest amount actually reserved (further
/// clamped by `budget`, the step's own `max_cost_usd`, when given).
///
/// # Errors
/// [`HarnessError`] when the load fails or any usable bound credential
/// cannot be materialized, or when the ceiling is already exhausted by
/// spend plus other active reservations. Transient failures (DB
/// backend errors, STS transport/timeout/429/5xx) are retryable;
/// decrypt failures, config errors, and a ceiling exhausted by other
/// running steps fail closed (non-retryable) rather than silently
/// dropping a provider.
pub(super) async fn resolve_task_credentials(
    deps: &LlmExecutionDeps,
    attempt_id: AttemptId,
    claimed: &ClaimedTask,
    model: Option<&str>,
    provider_ref: Option<&str>,
    budget: Option<CostUsd>,
    now: DateTime<Utc>,
) -> Result<(Vec<LlmCredentialOffer>, Option<CostUsd>), HarnessError> {
    let rows = deps
        .store
        .load_execution_connections(
            claimed.tenant_id,
            claimed.run.workflow_id.map(|id| id.as_uuid()),
            claimed.run.id.as_uuid(),
        )
        .await
        .map_err(|err| {
            HarnessError::launch_failed(
                format!("llm credential load failed: {err}"),
                err.is_transient(),
            )
        })?;
    let (usable, clamp) = plan(&rows, model, provider_ref, now).map_err(non_retryable)?;
    let mut offers = Vec::with_capacity(usable.len());
    for conn in usable.iter().copied() {
        let resolved = deps.source.resolve(conn).await.map_err(|err| {
            let message = format!(
                "llm credential for connection {} could not be resolved: {err}",
                conn.id
            );
            if matches!(
                err,
                crate::llm_provider::CredentialResolveError::Transient { .. }
            ) {
                retryable(message)
            } else {
                non_retryable(message)
            }
        })?;
        offers.push(LlmCredentialOffer {
            connection_id: conn.id,
            kind: conn.kind.clone(),
            material: resolved.material,
        });
    }
    let clamp = reserve_clamp(deps, attempt_id, &usable, clamp, budget, now).await?;
    Ok((offers, clamp))
}

/// Reserves the budget clamp against every in-scope ceiling-bearing
/// connection for `attempt_id` (issue #524). Returns the smallest
/// reserved amount as the effective clamp, or `None` when no in-scope
/// connection carries a ceiling. A connection that cannot reserve even
/// one micro (ceiling exhausted by recorded spend plus other steps'
/// active reservations) fails closed non-retryably, as an exhausted
/// connection does in [`plan`]. Any reservations made by this call are
/// released before the error returns.
async fn reserve_clamp(
    deps: &LlmExecutionDeps,
    attempt_id: AttemptId,
    usable: &[&LlmProviderConnection],
    clamp: Option<CostUsd>,
    budget: Option<CostUsd>,
    now: DateTime<Utc>,
) -> Result<Option<CostUsd>, HarnessError> {
    let Some(clamp) = clamp else {
        return Ok(None);
    };
    let mut desired = clamp.as_micros();
    if let Some(budget) = budget {
        desired = desired.min(budget.as_micros());
    }
    if desired <= 0 {
        return Ok(None);
    }
    let mut effective: Option<i64> = None;
    for conn in usable
        .iter()
        .filter(|conn| conn.spend_ceiling_micros_usd.is_some())
    {
        let reserved = deps
            .store
            .reserve_spend(attempt_id, conn.id, desired, now)
            .await;
        let reserved = match reserved {
            Ok(reserved) => reserved,
            Err(err) => {
                deps.release_reservations(attempt_id, now).await;
                return Err(HarnessError::launch_failed(
                    format!(
                        "spend-ceiling reservation for connection {} failed: {err}",
                        conn.id
                    ),
                    err.is_transient(),
                ));
            }
        };
        if reserved <= 0 {
            deps.release_reservations(attempt_id, now).await;
            return Err(non_retryable(format!(
                "spend ceiling exhausted for connection {} (recorded spend plus other running steps fill it); refusing to bill deployment-global env keys",
                conn.id
            )));
        }
        effective = Some(effective.map_or(reserved, |current: i64| current.min(reserved)));
    }
    Ok(effective
        .and_then(|micros| CostUsd::try_from_micros(micros).ok())
        .filter(|clamp| !clamp.is_zero()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm_enrollment::LlmProviderKind;
    use chrono::TimeZone;
    use uuid::Uuid;

    fn conn(kind: &str, ceiling: Option<i64>, spent: i64, enabled: bool) -> LlmProviderConnection {
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        LlmProviderConnection {
            id: Uuid::from_u128(1),
            tenant_id: Uuid::from_u128(2),
            kind: LlmProviderKind::parse(kind).unwrap(),
            display_name: "test".to_owned(),
            key_label: None,
            account_label: None,
            config_json: serde_json::json!({}),
            secret_encrypted: Some(b"ct".to_vec()),
            key_id: Some("v1".to_owned()),
            provider_expires_at: None,
            local_expires_at: None,
            spend_ceiling_micros_usd: ceiling,
            spent_micros_usd: spent,
            last_validated_at: None,
            enabled,
            connected_by_user_id: None,
            created_by_user_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn conn_with_id(id: u128, kind: &str) -> LlmProviderConnection {
        let mut conn = conn(kind, None, 0, true);
        conn.id = Uuid::from_u128(id);
        conn
    }

    fn now() -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000, 0).unwrap()
    }

    #[test]
    fn plan_clamps_to_in_scope_ceiling_and_excludes_exhausted() {
        let rows = vec![
            conn("openrouter", Some(1_000_000), 250_000, true),
            conn("anthropic", Some(100), 100, true), // exhausted -> excluded
            conn("openai", None, 0, false),          // disabled -> excluded
        ];
        let (usable, clamp) = plan(&rows, Some("openrouter/vendor/model"), None, now()).unwrap();
        assert_eq!(usable.len(), 1);
        assert_eq!(clamp, CostUsd::try_from_micros(750_000).ok());
        // Explicit selector naming a bound-but-exhausted kind fails
        // closed (issue #83) instead of returning an empty scope that
        // would fall back to env-global keys.
        let err = plan(&rows, Some("anthropic/claude-x"), None, now()).unwrap_err();
        assert!(err.contains("refusing to fall back"), "{err}");
    }

    // High-bit UUIDs: provider refs use the first 12 hex chars, so the
    // synthetic ids must differ there (sequential small ids would collide).
    const CONN_A: u128 = 1 << 120;
    const CONN_B: u128 = 2 << 120;

    #[test]
    fn plan_pinned_ref_bills_only_the_pinned_connection() {
        let a = conn_with_id(CONN_A, "bedrock");
        let pin_a = a.provider_ref();
        let rows = vec![a, conn_with_id(CONN_B, "bedrock")];
        let (scoped, _) = plan(
            &rows,
            Some("bedrock/amazon.nova-pro-v1:0"),
            Some(pin_a.as_str()),
            now(),
        )
        .unwrap();
        assert_eq!(
            scoped.first().map(|conn| conn.id),
            Some(Uuid::from_u128(CONN_A))
        );
    }

    #[test]
    fn plan_pinned_ref_rejects_rebound_connection() {
        // Revision pinned connection A; admin rebound the workflow to B.
        let pin_a = conn_with_id(CONN_A, "bedrock").provider_ref();
        let rows = vec![conn_with_id(CONN_B, "bedrock")];
        let err = plan(
            &rows,
            Some("bedrock/amazon.nova-pro-v1:0"),
            Some(pin_a.as_str()),
            now(),
        )
        .unwrap_err();
        assert!(err.contains("refusing to bill"), "{err}");
    }

    #[test]
    fn plan_unpinned_explicit_selector_uses_bound_connection_of_kind() {
        let rows = vec![
            conn_with_id(CONN_A, "openrouter"),
            conn_with_id(CONN_B, "anthropic"),
        ];
        let (scoped, _) = plan(&rows, Some("openrouter/meta/muse-ember-1.1"), None, now()).unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(
            scoped.first().map(|conn| conn.id),
            Some(Uuid::from_u128(CONN_A))
        );
    }

    #[test]
    fn plan_unpinned_selector_fails_closed_when_bound_kind_unusable() {
        // Bound connection of the selector kind, but disabled: must not
        // return Ok(empty) and fall back to env-global keys.
        let rows = vec![conn("openrouter", None, 0, false)];
        let err = plan(&rows, Some("openrouter/vendor/model"), None, now()).unwrap_err();
        assert!(err.contains("refusing to fall back"), "{err}");
        // Spend-exhausted bound connection: same fail-closed rule.
        let rows = vec![conn("openrouter", Some(100), 100, true)];
        let err = plan(&rows, Some("openrouter/vendor/model"), None, now()).unwrap_err();
        assert!(err.contains("refusing to fall back"), "{err}");
        // Expired bound connection: same fail-closed rule.
        let mut expired = conn("openrouter", None, 0, true);
        expired.local_expires_at = Some(now());
        let rows = vec![expired];
        let err = plan(&rows, Some("openrouter/vendor/model"), None, now()).unwrap_err();
        assert!(err.contains("refusing to fall back"), "{err}");
        // No bound connection of the kind at all: trusted-env path stays
        // open (explicit operator opt-in), so this is not an error.
        let rows = vec![conn("anthropic", None, 0, true)];
        let (scoped, _) = plan(&rows, Some("openrouter/vendor/model"), None, now()).unwrap();
        assert!(matches!(scoped.as_slice(), []));
    }

    #[test]
    fn plan_rejects_selectors_without_an_explicit_provider() {
        let rows = vec![conn_with_id(1, "openrouter")];
        for model in ["meta/muse-ember-1.1", "claude-sonnet-4-5", "openrouter/"] {
            let err = plan(&rows, Some(model), None, now()).unwrap_err();
            assert!(
                err.contains("must name an explicit provider"),
                "{model}: {err}"
            );
        }
        // Explicit selectors scope strictly to the named kind.
        let rows = vec![conn_with_id(1, "openrouter"), conn_with_id(2, "anthropic")];
        let (scoped, _) = plan(&rows, Some("openrouter/vendor/model"), None, now()).unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(
            scoped.first().map(|conn| conn.kind.as_str()),
            Some("openrouter")
        );
    }

    // --- Spend-ceiling reservations (issue #524) and federated expiry
    // --- caps (issue #525), exercised through `resolve_task_credentials`
    // --- with in-memory fakes that mirror the store semantics.

    struct FakeSpendStore {
        conns: Vec<LlmProviderConnection>,
        reservations: std::sync::Mutex<std::collections::HashMap<(Uuid, Uuid), i64>>,
    }

    #[async_trait::async_trait]
    impl LlmProviderStore for FakeSpendStore {
        async fn create_llm_auth_request(
            &self,
            _: &crate::llm_provider::NewLlmAuthRequest,
        ) -> Result<(), crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn consume_llm_auth_request(
            &self,
            _: &crate::identity::AuthContext,
            _: &crate::ids::Sha256Hex,
            _: DateTime<Utc>,
        ) -> Result<
            Option<crate::llm_provider::ConsumedLlmAuthRequest>,
            crate::error::LlmProviderStoreError,
        > {
            unimplemented!()
        }
        async fn purge_expired_llm_auth_requests(
            &self,
            _: DateTime<Utc>,
            _: u32,
        ) -> Result<u64, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn insert_connection(
            &self,
            _: &crate::identity::AuthContext,
            _: &crate::llm_provider::NewLlmProviderConnection,
            _: DateTime<Utc>,
        ) -> Result<LlmProviderConnection, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn update_connection_secret(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
            _: &crate::llm_provider::ReloginSecret,
            _: DateTime<Utc>,
        ) -> Result<LlmProviderConnection, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn get_connection(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
        ) -> Result<Option<LlmProviderConnection>, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn list_connections(
            &self,
            _: &crate::identity::AuthContext,
        ) -> Result<Vec<LlmProviderConnection>, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn patch_connection(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
            _: &crate::llm_provider::LlmProviderPatch,
            _: DateTime<Utc>,
        ) -> Result<LlmProviderConnection, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn delete_connection(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
            _: DateTime<Utc>,
        ) -> Result<bool, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn list_workflow_bindings(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
        ) -> Result<Vec<crate::llm_provider::LlmProviderBinding>, crate::error::LlmProviderStoreError>
        {
            unimplemented!()
        }
        async fn bind_workflow_llm_provider(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
            _: Uuid,
            _: DateTime<Utc>,
        ) -> Result<crate::llm_provider::LlmProviderBinding, crate::error::LlmProviderStoreError>
        {
            unimplemented!()
        }
        async fn unbind_workflow_llm_provider(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
            _: Uuid,
            _: DateTime<Utc>,
        ) -> Result<bool, crate::error::LlmProviderStoreError> {
            unimplemented!()
        }
        async fn replace_workflow_bindings(
            &self,
            _: &crate::identity::AuthContext,
            _: Uuid,
            _: &[Uuid],
            _: DateTime<Utc>,
        ) -> Result<Vec<crate::llm_provider::LlmProviderBinding>, crate::error::LlmProviderStoreError>
        {
            unimplemented!()
        }
        async fn load_execution_connections(
            &self,
            _: Uuid,
            _: Option<Uuid>,
            _: Uuid,
        ) -> Result<Vec<LlmProviderConnection>, crate::error::LlmProviderStoreError> {
            Ok(self.conns.clone())
        }
        async fn reserve_spend(
            &self,
            attempt_id: AttemptId,
            connection_id: Uuid,
            amount_micros: i64,
            _: DateTime<Utc>,
        ) -> Result<i64, crate::error::LlmProviderStoreError> {
            if amount_micros <= 0 {
                return Ok(0);
            }
            let conn = self
                .conns
                .iter()
                .find(|conn| conn.id == connection_id)
                .ok_or(crate::error::LlmProviderStoreError::LlmProviderNotFound(
                    connection_id,
                ))?;
            let Some(ceiling) = conn.spend_ceiling_micros_usd else {
                return Ok(amount_micros);
            };
            let mut reservations = self.reservations.lock().unwrap();
            if let Some(reserved) = reservations.get(&(attempt_id.as_uuid(), connection_id)) {
                return Ok(*reserved);
            }
            let active: i64 = reservations
                .iter()
                .filter(|((_, conn_id), _)| *conn_id == connection_id)
                .map(|(_, amount)| *amount)
                .sum();
            let remaining = ceiling
                .saturating_sub(conn.spent_micros_usd)
                .saturating_sub(active)
                .max(0);
            let reserved = amount_micros.min(remaining);
            if reserved > 0 {
                reservations.insert((attempt_id.as_uuid(), connection_id), reserved);
            }
            Ok(reserved)
        }
        async fn settle_spend_reservations(
            &self,
            attempt_id: AttemptId,
            _: DateTime<Utc>,
        ) -> Result<(), crate::error::LlmProviderStoreError> {
            let mut reservations = self.reservations.lock().unwrap();
            reservations.retain(|(attempt, _), _| *attempt != attempt_id.as_uuid());
            Ok(())
        }
    }

    struct FakeSource;

    #[async_trait::async_trait]
    impl CredentialSource for FakeSource {
        async fn resolve(
            &self,
            _conn: &LlmProviderConnection,
        ) -> Result<
            crate::llm_provider::ResolvedCredential,
            crate::llm_provider::CredentialResolveError,
        > {
            Ok(crate::llm_provider::ResolvedCredential {
                material: CredentialMaterial::ApiKey(secrecy::SecretString::from("test-key")),
            })
        }
    }

    fn deps_with_conn(ceiling: i64, spent: i64) -> LlmExecutionDeps {
        let store = FakeSpendStore {
            conns: vec![conn("openrouter", Some(ceiling), spent, true)],
            reservations: std::sync::Mutex::new(std::collections::HashMap::new()),
        };
        LlmExecutionDeps {
            store: Arc::new(store),
            source: Arc::new(FakeSource),
        }
    }

    #[tokio::test]
    async fn parallel_resolves_partition_a_shared_ceiling() {
        // Ceiling 10 USD, budget 5 USD per step: exactly two steps may
        // reserve; the third fails closed instead of each being granted
        // the whole remainder (issue #524).
        let deps = deps_with_conn(10_000_000, 0);
        let claimed = crate::test_support::test_claimed_task(now());
        let budget = CostUsd::from_usd_whole(5);
        let (_, clamp) = resolve_task_credentials(
            &deps,
            AttemptId::new(),
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            Some(budget),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(clamp, Some(budget));
        let (_, clamp) = resolve_task_credentials(
            &deps,
            AttemptId::new(),
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            Some(budget),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(clamp, Some(budget));
        let err = resolve_task_credentials(
            &deps,
            AttemptId::new(),
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            Some(budget),
            now(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("spend ceiling exhausted"), "{err}");
        // Without a step budget the first step reserves the whole
        // remainder and a second parallel resolve has nothing left.
        let deps = deps_with_conn(10_000_000, 0);
        let (_, clamp) = resolve_task_credentials(
            &deps,
            AttemptId::new(),
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            None,
            now(),
        )
        .await
        .unwrap();
        assert_eq!(clamp, CostUsd::try_from_micros(10_000_000).ok());
        let err = resolve_task_credentials(
            &deps,
            AttemptId::new(),
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            None,
            now(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("spend ceiling exhausted"), "{err}");
    }

    #[tokio::test]
    async fn settling_a_reservation_frees_the_ceiling_again() {
        // Reservation held by a step whose spend is then recorded: after
        // settling, another step may reserve (issue #524 settle path).
        let deps = deps_with_conn(10_000_000, 0);
        let claimed = crate::test_support::test_claimed_task(now());
        let first = AttemptId::new();
        let budget = CostUsd::from_usd_whole(10);
        let (_, clamp) = resolve_task_credentials(
            &deps,
            first,
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            Some(budget),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(clamp, Some(budget));
        deps.release_reservations(first, now()).await;
        let (_, clamp) = resolve_task_credentials(
            &deps,
            AttemptId::new(),
            &claimed,
            Some("openrouter/vendor/model"),
            None,
            Some(budget),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(clamp, Some(budget));
    }

    #[test]
    fn min_federated_expiry_picks_the_earliest_federated_offer() {
        // Issue #525: the cap must use the earliest expiry, ignoring
        // stored-secret offers that never expire.
        let far = now() + chrono::Duration::hours(4);
        let near = now() + chrono::Duration::minutes(15);
        let federated = |expires_at: DateTime<Utc>| LlmCredentialOffer {
            connection_id: Uuid::from_u128(9),
            kind: LlmProviderKind::bedrock(),
            material: CredentialMaterial::Federated(crate::llm_bedrock::FederatedCredential {
                access_key_id: "ASIATEST".to_owned(),
                secret_access_key: secrecy::SecretString::from("secret"),
                session_token: None,
                region: crate::llm_bedrock::AwsRegion::parse("us-east-1").unwrap(),
                expires_at,
            }),
        };
        let api_key = LlmCredentialOffer {
            connection_id: Uuid::from_u128(8),
            kind: LlmProviderKind::parse("openrouter").unwrap(),
            material: CredentialMaterial::ApiKey(secrecy::SecretString::from("key")),
        };
        assert_eq!(min_federated_expiry(&[]), None);
        assert_eq!(min_federated_expiry(std::slice::from_ref(&api_key)), None);
        assert_eq!(
            min_federated_expiry(&[federated(far), api_key, federated(near)]),
            Some(near)
        );
    }
}
