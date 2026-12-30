//! PostgreSQL implementation of [`IntakeRuleStore`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{IntakeStoreError, SharedStoreError};
use factory_core::identity::AuthContext;
use factory_core::ids::{IntakeRuleId, RepositoryId, WorkflowId};
use factory_core::intake::{
    IntakeRule, IntakeRuleListCursor, IntakeRulePatch, IntakeRuleStore,
    MAX_INTAKE_RULES_PAGE_QUERY, MAX_INTAKE_RULES_PER_TENANT, NewIntakeRule, TriggerFilter,
    TriggerKind, WorkPriority,
};
use factory_core::model::LimitCeiling;
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{decode_json, encode_json, is_unique_violation, lock_tenant_tx, map_sqlx_err};
use crate::repositories::lock_repository_tx;

#[derive(FromRow)]
struct IntakeRuleRow {
    id: Uuid,
    tenant_id: Uuid,
    repository_id: Uuid,
    name: String,
    enabled: bool,
    filter_json: serde_json::Value,
    workflow_id: Uuid,
    target_ref: String,
    priority: i16,
    prompt_template: String,
    verify_command_json: serde_json::Value,
    limits_json: serde_json::Value,
    triage_config_json: serde_json::Value,
    created_by_user_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl IntakeRuleRow {
    fn into_domain(self) -> Result<IntakeRule, SharedStoreError> {
        let filter: TriggerFilter = decode_json(self.filter_json, "intake_rule", "filter_json")?;
        let verify_command: Vec<String> = decode_json(
            self.verify_command_json,
            "intake_rule",
            "verify_command_json",
        )?;
        let limits: LimitCeiling = decode_json(self.limits_json, "intake_rule", "limits_json")?;
        let priority =
            WorkPriority::from_score(self.priority).ok_or_else(|| SharedStoreError::Decode {
                entity: "intake_rule",
                message: format!("unknown priority score {}", self.priority),
                source: None,
            })?;
        Ok(IntakeRule {
            id: IntakeRuleId::from_uuid(self.id),
            tenant_id: self.tenant_id,
            repository_id: RepositoryId::from_uuid(self.repository_id),
            name: self.name,
            enabled: self.enabled,
            filter,
            workflow_id: WorkflowId::from_uuid(self.workflow_id),
            target_ref: self.target_ref,
            priority,
            prompt_template: self.prompt_template,
            verify_command,
            limits,
            triage_config_json: self.triage_config_json,
            created_by_user_id: self.created_by_user_id,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

const RULE_COLUMNS: &str = "id, tenant_id, repository_id, name, enabled, filter_json, \
    workflow_id, target_ref, priority, prompt_template, verify_command_json, \
    limits_json, triage_config_json, created_by_user_id, created_at, updated_at";

/// Phase 1–3 guard: rejects non-`none` triage configs until Phase 4 lands so
/// work items cannot become stranded in `pending_triage`.
fn check_triage_supported(triage_config_json: &serde_json::Value) -> Result<(), IntakeStoreError> {
    let mode = triage_config_json
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("none");
    if mode != "none" {
        return Err(IntakeStoreError::InvalidIntakeRequest {
            reason: "triage mode must be `none` until triage execution is enabled".to_owned(),
        });
    }
    Ok(())
}

/// Guard: rejects trigger filters with no matching engine until the
/// corresponding webhook/source intake lands, so rules cannot be stored
/// enabled but never fire (issue #317 §8).
fn check_filter_supported(filter: &TriggerFilter) -> Result<(), IntakeStoreError> {
    match filter {
        TriggerFilter::GithubIssueLabeled { .. }
        | TriggerFilter::GithubIssueAssigned { .. }
        | TriggerFilter::GithubIssueCommentMention { .. } => Ok(()),
        TriggerFilter::GithubSecurityAlert { .. } | TriggerFilter::ExternalSource { .. } => {
            Err(IntakeStoreError::InvalidIntakeRequest {
                reason:
                    "github_security_alert and external_source intake rules are not yet supported"
                        .to_owned(),
            })
        }
    }
}

pub(crate) async fn validate_workflow_ref_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: WorkflowId,
) -> Result<(), IntakeStoreError> {
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT archived_at IS NULL FROM workflows WHERE tenant_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(tenant_id)
    .bind(workflow_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    match active {
        None => Err(IntakeStoreError::WorkflowNotFound(workflow_id)),
        Some(false) => Err(IntakeStoreError::WorkflowArchived(workflow_id)),
        Some(true) => Ok(()),
    }
}

/// Validates the workflow reference carried by a patch update.
///
/// Shared by intake rules and schedules so the two cannot diverge:
/// disabling must work even when the workflow has since been archived,
/// so the reference is only required to be active when the patch
/// (re-)enables the entity or names a workflow.
pub(crate) async fn validate_workflow_ref_for_patch_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: WorkflowId,
    was_enabled: bool,
    now_enabled: bool,
    workflow_named_in_patch: bool,
) -> Result<(), IntakeStoreError> {
    if (now_enabled && !was_enabled) || workflow_named_in_patch {
        validate_workflow_ref_tx(tx, tenant_id, workflow_id).await
    } else {
        Ok(())
    }
}

#[async_trait]
impl IntakeRuleStore for PgStore {
    async fn create_intake_rule(
        &self,
        auth: &AuthContext,
        rule: &NewIntakeRule,
        now: DateTime<Utc>,
    ) -> Result<IntakeRule, IntakeStoreError> {
        auth.require_admin("creating intake rules")?;
        check_triage_supported(&rule.triage_config_json)?;
        check_filter_supported(&rule.filter)?;

        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Canonical lock order: repositories FOR SHARE first.
        let _repo = lock_repository_tx(&mut tx, auth.tenant_id, rule.repository_id).await?;
        validate_workflow_ref_tx(&mut tx, auth.tenant_id, rule.workflow_id).await?;
        // Serialize per-tenant creators so the count is stable when
        // the insert below runs: concurrent creates would otherwise
        // each count below the cap and all insert, exceeding it.
        lock_tenant_tx(&mut tx, auth.tenant_id).await?;

        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM intake_rules WHERE tenant_id = $1 AND archived_at IS NULL",
        )
        .bind(auth.tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if u64::try_from(active_count).unwrap_or(u64::MAX) >= MAX_INTAKE_RULES_PER_TENANT {
            return Err(IntakeStoreError::IntakeRuleConflict {
                reason: format!(
                    "tenant reached max {MAX_INTAKE_RULES_PER_TENANT} active intake rules"
                ),
            });
        }

        let id = IntakeRuleId::new();
        let inserted = sqlx::query_as::<_, IntakeRuleRow>(&format!(
            "INSERT INTO intake_rules ( \
                id, tenant_id, repository_id, name, enabled, trigger_kind, filter_json, \
                workflow_id, target_ref, priority, prompt_template, verify_command_json, \
                limits_json, triage_config_json, created_by_user_id, created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16) \
             RETURNING {RULE_COLUMNS}"
        ))
        .bind(id.as_uuid())
        .bind(auth.tenant_id)
        .bind(rule.repository_id.as_uuid())
        .bind(&rule.name)
        .bind(rule.enabled)
        .bind(rule.filter.trigger_kind().as_str())
        .bind(encode_json(&rule.filter)?)
        .bind(rule.workflow_id.as_uuid())
        .bind(&rule.target_ref)
        .bind(rule.priority.as_score())
        .bind(&rule.prompt_template)
        .bind(encode_json(&rule.verify_command)?)
        .bind(encode_json(&rule.limits)?)
        .bind(&rule.triage_config_json)
        .bind(auth.user_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await;

        let row = match inserted {
            Ok(row) => row,
            Err(err) if is_unique_violation(&err, None) => {
                return Err(IntakeStoreError::IntakeRuleConflict {
                    reason: format!(
                        "an active intake rule named `{}` already exists for this repository",
                        rule.name
                    ),
                });
            }
            Err(err) => return Err(IntakeStoreError::from(map_sqlx_err(err))),
        };
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_domain().map_err(Into::into)
    }

    async fn list_intake_rules(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
        after: Option<IntakeRuleListCursor>,
    ) -> Result<Vec<IntakeRule>, IntakeStoreError> {
        let limit = i64::from(limit.clamp(1, MAX_INTAKE_RULES_PAGE_QUERY));
        let (after_at, after_id) =
            after.map_or((None, None), |c| (Some(c.created_at), Some(c.id.as_uuid())));
        let rows = sqlx::query_as::<_, IntakeRuleRow>(&format!(
            "SELECT {RULE_COLUMNS} FROM intake_rules \
             WHERE tenant_id = $1 AND archived_at IS NULL \
               AND ($2::uuid IS NULL OR repository_id = $2) \
               AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4)) \
             ORDER BY created_at DESC, id DESC LIMIT $5"
        ))
        .bind(auth.tenant_id)
        .bind(repository_id.map(|r| r.as_uuid()))
        .bind(after_at)
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn get_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
    ) -> Result<IntakeRule, IntakeStoreError> {
        sqlx::query_as::<_, IntakeRuleRow>(&format!(
            "SELECT {RULE_COLUMNS} FROM intake_rules \
             WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::IntakeRuleNotFound(id))?
        .into_domain()
        .map_err(Into::into)
    }

    async fn update_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        patch: &IntakeRulePatch,
        now: DateTime<Utc>,
    ) -> Result<IntakeRule, IntakeStoreError> {
        auth.require_admin("updating intake rules")?;
        if let Some(triage) = &patch.triage_config_json {
            check_triage_supported(triage)?;
        }
        if let Some(filter) = &patch.filter {
            check_filter_supported(filter)?;
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let current = sqlx::query_as::<_, IntakeRuleRow>(&format!(
            "SELECT {RULE_COLUMNS} FROM intake_rules \
             WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::IntakeRuleNotFound(id))?
        .into_domain()?;

        let name = patch.name.clone().unwrap_or(current.name);
        let enabled = patch.enabled.unwrap_or(current.enabled);
        let filter = patch.filter.clone().unwrap_or(current.filter);
        let workflow_id = patch.workflow_id.unwrap_or(current.workflow_id);
        let target_ref = patch.target_ref.clone().unwrap_or(current.target_ref);
        let priority = patch.priority.unwrap_or(current.priority);
        let prompt_template = patch
            .prompt_template
            .clone()
            .unwrap_or(current.prompt_template);
        let verify_command = patch
            .verify_command
            .clone()
            .unwrap_or(current.verify_command);
        let limits = patch
            .limits
            .as_ref()
            .map_or(current.limits.clone(), |p| p.clone().apply(&current.limits));
        let triage_config_json = patch
            .triage_config_json
            .clone()
            .unwrap_or(current.triage_config_json);

        validate_workflow_ref_for_patch_tx(
            &mut tx,
            auth.tenant_id,
            workflow_id,
            current.enabled,
            enabled,
            patch.workflow_id.is_some(),
        )
        .await?;

        let updated = sqlx::query_as::<_, IntakeRuleRow>(&format!(
            "UPDATE intake_rules \
             SET name = $1, enabled = $2, trigger_kind = $3, filter_json = $4, \
                 workflow_id = $5, target_ref = $6, priority = $7, prompt_template = $8, \
                 verify_command_json = $9, limits_json = $10, triage_config_json = $11, \
                 updated_at = $12 \
             WHERE tenant_id = $13 AND id = $14 \
             RETURNING {RULE_COLUMNS}"
        ))
        .bind(&name)
        .bind(enabled)
        .bind(filter.trigger_kind().as_str())
        .bind(encode_json(&filter)?)
        .bind(workflow_id.as_uuid())
        .bind(&target_ref)
        .bind(priority.as_score())
        .bind(&prompt_template)
        .bind(encode_json(&verify_command)?)
        .bind(encode_json(&limits)?)
        .bind(&triage_config_json)
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_one(&mut *tx)
        .await;

        let row = match updated {
            Ok(row) => row,
            Err(err) if is_unique_violation(&err, None) => {
                return Err(IntakeStoreError::IntakeRuleConflict {
                    reason: format!(
                        "an active intake rule named `{name}` already exists for this repository"
                    ),
                });
            }
            Err(err) => return Err(IntakeStoreError::from(map_sqlx_err(err))),
        };
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_domain().map_err(Into::into)
    }

    async fn archive_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        auth.require_admin("deleting intake rules")?;
        let res = sqlx::query(
            "UPDATE intake_rules SET archived_at = $1, enabled = false, updated_at = $1 \
             WHERE tenant_id = $2 AND id = $3 AND archived_at IS NULL",
        )
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(IntakeStoreError::IntakeRuleNotFound(id));
        }
        Ok(())
    }

    async fn match_rules_for_repository(
        &self,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        trigger_kind: TriggerKind,
        include_inactive: bool,
    ) -> Result<Vec<IntakeRule>, IntakeStoreError> {
        let rows = sqlx::query_as::<_, IntakeRuleRow>(&format!(
            "SELECT {RULE_COLUMNS} FROM intake_rules \
             WHERE tenant_id = $1 AND repository_id = $2 AND trigger_kind = $3 \
               AND ($4 OR (enabled = true AND archived_at IS NULL)) \
             ORDER BY priority DESC, created_at ASC, id ASC"
        ))
        .bind(tenant_id)
        .bind(repository_id.as_uuid())
        .bind(trigger_kind.as_str())
        .bind(include_inactive)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use factory_core::ids::IntakeSourceId;

    use super::check_filter_supported;

    #[test]
    fn unimplemented_filter_kinds_are_rejected() {
        for filter in [
            factory_core::intake::TriggerFilter::GithubSecurityAlert {
                alert_types: vec!["dependabot".to_owned()],
            },
            factory_core::intake::TriggerFilter::ExternalSource {
                source_id: IntakeSourceId::new(),
            },
        ] {
            assert!(check_filter_supported(&filter).is_err(), "{filter:?}");
        }
    }
}
