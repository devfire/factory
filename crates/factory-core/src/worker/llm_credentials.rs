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

use crate::error::{HarnessError, HarnessErrorKind};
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
    HarnessError::new(HarnessErrorKind::LaunchFailed {
        message,
        retryable: false,
    })
}

fn retryable(message: String) -> HarnessError {
    HarnessError::new(HarnessErrorKind::LaunchFailed {
        message,
        retryable: true,
    })
}

fn ceiling_remaining_micros(conn: &LlmProviderConnection) -> Option<i64> {
    conn.spend_ceiling_micros_usd
        .map(|ceiling| ceiling - conn.spent_micros_usd)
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
/// # Errors
/// [`HarnessError`] when the load fails or any usable bound credential
/// cannot be materialized. Transient failures (DB backend errors,
/// STS transport/timeout/429/5xx) are retryable; decrypt failures and
/// config errors fail closed (non-retryable) rather than silently
/// dropping a provider.
pub(super) async fn resolve_task_credentials(
    deps: &LlmExecutionDeps,
    claimed: &ClaimedTask,
    model: Option<&str>,
    provider_ref: Option<&str>,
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
            if matches!(err, crate::error::StoreError::Backend { .. }) {
                retryable(format!("llm credential load failed: {err}"))
            } else {
                non_retryable(format!("llm credential load failed: {err}"))
            }
        })?;
    let (usable, clamp) = plan(&rows, model, provider_ref, now).map_err(non_retryable)?;
    let mut offers = Vec::with_capacity(usable.len());
    for conn in usable {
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
        assert!(scoped.is_empty());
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

    #[test]
    fn selector_kinds_mirror_scope_rules() {
        assert_eq!(
            factory_dsl::explicit_model_provider("openrouter/anthropic/claude-sonnet-4"),
            Some("openrouter")
        );
        assert_eq!(
            factory_dsl::explicit_model_provider("gemini/gemini-2"),
            Some("google")
        );
        assert_eq!(
            factory_dsl::explicit_model_provider("deepseek/deepseek-v4"),
            None
        );
        assert_eq!(
            factory_dsl::explicit_model_provider("claude-sonnet-4"),
            None
        );
    }
}
