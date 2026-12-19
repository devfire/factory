//! Task-start tenant LLM credential resolution (issue #52 Phase 2).
//!
//! No credential cache: at task start the worker loads the rows bound to
//! the run's workflow (or snapshotted onto an inline run) from Postgres,
//! drops expired/disabled/ceiling-exhausted rows, decrypts the rest via
//! [`CredentialSource`] into per-task offers, and clamps the task budget
//! to the smallest remaining spend ceiling among in-scope connections.
//! Resolution failures are non-retryable: retrying cannot resurrect a
//! dead credential, and workflows must not burn retries on one.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::error::HarnessError;
use crate::llm_crypto::SecretDecryptionRing;
use crate::llm_enrollment::{CredentialSource, StoredSecretCredentialSource};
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
    ) -> Result<
        crate::llm_provider::ResolvedCredential,
        crate::llm_provider::CredentialResolveError,
    > {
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
    HarnessError::LaunchFailed {
        message,
        retryable: false,
        cost_usd: None,
    }
}

/// The provider kind explicitly named by a `<provider>/<model>` selector,
/// mirroring the harness scope rules: an `openrouter/` prefix names
/// `OpenRouter` (full remainder is the model id), `gemini` aliases `Google`.
/// Bare/fuzzy selectors name no kind.
#[must_use]
pub(super) fn selector_provider_kind(model: &str) -> Option<&'static str> {
    let (prefix, _rest) = model.split_once('/')?;
    match prefix {
        "anthropic" => Some("anthropic"),
        "openai" => Some("openai"),
        "openrouter" => Some("openrouter"),
        "google" | "gemini" => Some("google"),
        "bedrock" => Some("bedrock"),
        _ => None,
    }
}

fn ceiling_remaining_micros(conn: &LlmProviderConnection) -> Option<i64> {
    conn.spend_ceiling_micros_usd
        .map(|ceiling| ceiling - conn.spent_micros_usd)
}

/// Usable rows (enabled, unexpired, ceiling not exhausted) plus the grant
/// budget clamp: the minimum remaining ceiling over in-scope rows
/// (`None` = no in-scope connection carries a ceiling). An explicit
/// selector scopes by its provider kind; fuzzy selectors scope to all.
fn plan<'a>(
    rows: &'a [LlmProviderConnection],
    model: Option<&str>,
    now: DateTime<Utc>,
) -> (Vec<&'a LlmProviderConnection>, Option<CostUsd>) {
    let usable: Vec<&LlmProviderConnection> = rows
        .iter()
        .filter(|conn| {
            conn.is_usable_at(now)
                && ceiling_remaining_micros(conn).is_none_or(|remaining| remaining > 0)
        })
        .collect();
    let selector_kind = model.and_then(selector_provider_kind);
    let clamp = usable
        .iter()
        .filter(|conn| {
            selector_kind.is_none_or(|kind| conn.kind.as_str() == kind)
        })
        .filter_map(|conn| ceiling_remaining_micros(conn))
        .min()
        .and_then(|micros| CostUsd::try_from_micros(micros).ok())
        .filter(|clamp| !clamp.is_zero());
    (usable, clamp)
}

/// Loads, filters, and decrypts the tenant credentials for one task.
/// Returns the offers plus the spend-ceiling budget clamp, if any.
///
/// # Errors
/// Non-retryable [`HarnessError`] when the load fails or any usable
/// bound credential cannot be materialized (decrypt failure fails the
/// whole task closed rather than silently dropping a provider).
pub(super) async fn resolve_task_credentials(
    deps: &LlmExecutionDeps,
    claimed: &ClaimedTask,
    model: Option<&str>,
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
        .map_err(|err| non_retryable(format!("llm credential load failed: {err}")))?;
    let (usable, clamp) = plan(&rows, model, now);
    let mut offers = Vec::with_capacity(usable.len());
    for conn in usable {
        let resolved = deps
            .source
            .resolve(conn)
            .await
            .map_err(|err| {
                non_retryable(format!(
                    "llm credential for connection {} could not be resolved: {err}",
                    conn.id
                ))
            })?;
        offers.push(LlmCredentialOffer {
            connection_id: conn.id,
            kind: conn.kind.clone(),
            secret: resolved.secret,
            federated: resolved.federated,
        });
    }
    Ok((offers, clamp))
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
        let (usable, clamp) = plan(&rows, Some("openrouter/vendor/model"), now());
        assert_eq!(usable.len(), 1);
        assert_eq!(clamp, CostUsd::try_from_micros(750_000).ok());
        // Explicit selector naming an unbound kind: no in-scope clamp.
        let (_, clamp) = plan(&rows, Some("anthropic/claude-x"), now());
        assert_eq!(clamp, None);
    }

    #[test]
    fn selector_kinds_mirror_scope_rules() {
        assert_eq!(
            selector_provider_kind("openrouter/anthropic/claude-sonnet-4"),
            Some("openrouter")
        );
        assert_eq!(selector_provider_kind("gemini/gemini-2"), Some("google"));
        assert_eq!(selector_provider_kind("deepseek/deepseek-v4"), None);
        assert_eq!(selector_provider_kind("claude-sonnet-4"), None);
    }
}
