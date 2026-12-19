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
/// Bare ids and fuzzy vendor prefixes name no kind and are rejected by
/// [`plan`] — there is no "any bound provider" scope.
#[must_use]
pub(super) fn selector_provider_kind(model: &str) -> Option<&'static str> {
    let (prefix, rest) = model.split_once('/')?;
    if rest.trim().is_empty() {
        return None;
    }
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
/// (`None` = no in-scope connection carries a ceiling). A selector scopes
/// strictly by its explicit provider kind; a selector naming no provider
/// fails closed.
///
/// Provider pinning: when the workflow revision pinned an exact
/// connection (`provider_ref`), only that connection is in scope and a
/// binding pointing at any other connection of the kind fails closed —
/// an admin rebinding A→B can therefore never silently bill B under an
/// A-pinned revision. Saved-workflow tasks whose selector names an
/// explicit provider kind likewise require a pin whenever a usable
/// tenant connection of that kind is bound. Inline runs are exempt
/// (the submitter's `llm_provider_ids` are the run-level pin). The
/// `Err(String)` is the non-retryable failure message.
fn plan<'a>(
    rows: &'a [LlmProviderConnection],
    model: Option<&str>,
    provider_ref: Option<&str>,
    saved_workflow: bool,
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
        Some(model) => Some(selector_provider_kind(model).ok_or_else(|| {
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
                return Err(
                    if rows.iter().any(|conn| conn.provider_ref() == pin) {
                        format!(
                            "pinned llm_provider_ref `{pin}` is bound but disabled, \
                             expired, or spend-exhausted"
                        )
                    } else if let Some(other) =
                        rows.iter().find(|conn| conn.kind.as_str() == pin_kind)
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
                    },
                );
            }
        }
    } else if saved_workflow
        && let Some(kind) = selector_kind
        && let Some(bound) = usable.iter().find(|conn| conn.kind.as_str() == kind)
    {
        return Err(format!(
            "saved-workflow task with an explicit provider model must pin \
             llm_provider_ref (bound connection is `{}`); refusing to bill whichever \
             connection is currently bound",
            bound.provider_ref()
        ));
    } else if let Some(kind) = selector_kind {
        // Inline runs (submitter's `llm_provider_ids` are the run-level
        // pin) and unbound saved-workflow kinds: only connections of the
        // named kind are in scope — never every bound connection.
        usable
            .into_iter()
            .filter(|conn| conn.kind.as_str() == kind)
            .collect()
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
/// Non-retryable [`HarnessError`] when the load fails or any usable
/// bound credential cannot be materialized (decrypt failure fails the
/// whole task closed rather than silently dropping a provider).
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
        .map_err(|err| non_retryable(format!("llm credential load failed: {err}")))?;
    let (usable, clamp) = plan(
        &rows,
        model,
        provider_ref,
        claimed.run.workflow_id.is_some(),
        now,
    )
    .map_err(non_retryable)?;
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
        let (usable, clamp) =
            plan(&rows, Some("openrouter/vendor/model"), None, false, now()).unwrap();
        assert_eq!(usable.len(), 1);
        assert_eq!(clamp, CostUsd::try_from_micros(750_000).ok());
        // Explicit selector naming an unbound kind: no in-scope clamp.
        let (_, clamp) = plan(&rows, Some("anthropic/claude-x"), None, false, now()).unwrap();
        assert_eq!(clamp, None);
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
            true,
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
            true,
            now(),
        )
        .unwrap_err();
        assert!(err.contains("refusing to bill"), "{err}");
    }

    #[test]
    fn plan_saved_explicit_selector_requires_pin_but_inline_does_not() {
        let rows = vec![conn_with_id(1, "bedrock")];
        let err = plan(&rows, Some("bedrock/amazon.nova-pro-v1:0"), None, true, now())
            .unwrap_err();
        assert!(err.contains("must pin"), "{err}");
        let (scoped, _) = plan(&rows, Some("bedrock/amazon.nova-pro-v1:0"), None, false, now())
            .unwrap();
        assert_eq!(scoped.len(), 1);
    }

    #[test]
    fn plan_rejects_selectors_without_an_explicit_provider() {
        let rows = vec![conn_with_id(1, "openrouter")];
        for model in ["meta/muse-ember-1.1", "claude-sonnet-4-5", "openrouter/"] {
            let err = plan(&rows, Some(model), None, false, now()).unwrap_err();
            assert!(err.contains("must name an explicit provider"), "{model}: {err}");
        }
        // Inline explicit selectors scope strictly to the named kind.
        let rows = vec![conn_with_id(1, "openrouter"), conn_with_id(2, "anthropic")];
        let (scoped, _) = plan(&rows, Some("openrouter/vendor/model"), None, false, now())
            .unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped.first().map(|conn| conn.kind.as_str()), Some("openrouter"));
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
