//! Shared intake-rule administration service (tenant admin for mutations).

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{IntakeRuleId, RepositoryId};
use factory_core::intake::{
    IntakeRule, IntakeRuleListCursor, IntakeRulePatch, IntakeRuleStore, NewIntakeRule,
    validate_work_item_run_inputs,
};
use factory_core::model::LimitCeiling;
use factory_core::ports::Clock;

use crate::error::ApiError;

#[derive(Clone)]
pub struct IntakeRuleService {
    store: Arc<dyn IntakeRuleStore>,
    clock: Arc<dyn Clock>,
}

impl IntakeRuleService {
    #[must_use]
    pub fn new(store: Arc<dyn IntakeRuleStore>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    pub async fn create(
        &self,
        auth: &AuthContext,
        rule: &NewIntakeRule,
    ) -> Result<IntakeRule, ApiError> {
        // Role check before input validation so non-admins always receive 403.
        auth.require_admin("creating intake rules")?;
        validate_work_item_run_inputs(
            if rule.prompt_template.trim().is_empty() {
                "placeholder"
            } else {
                &rule.prompt_template
            },
            &rule.verify_command,
            &rule.limits,
        )?;
        Ok(self
            .store
            .create_intake_rule(auth, rule, self.clock.now())
            .await?)
    }

    pub async fn list(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
        after: Option<IntakeRuleListCursor>,
    ) -> Result<Vec<IntakeRule>, ApiError> {
        Ok(self
            .store
            .list_intake_rules(auth, repository_id, limit, after)
            .await?)
    }

    pub async fn get(&self, auth: &AuthContext, id: IntakeRuleId) -> Result<IntakeRule, ApiError> {
        Ok(self.store.get_intake_rule(auth, id).await?)
    }

    pub async fn update(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        patch: &IntakeRulePatch,
    ) -> Result<IntakeRule, ApiError> {
        auth.require_admin("updating intake rules")?;
        if patch.verify_command.is_some() || patch.limits.is_some() {
            let limits = patch
                .limits
                .clone()
                .map_or_else(LimitCeiling::default, |p| p.apply(&LimitCeiling::default()));
            let verify = patch.verify_command.as_deref().unwrap_or(&[]);
            validate_work_item_run_inputs("placeholder", verify, &limits)?;
        }
        Ok(self
            .store
            .update_intake_rule(auth, id, patch, self.clock.now())
            .await?)
    }

    pub async fn delete(&self, auth: &AuthContext, id: IntakeRuleId) -> Result<(), ApiError> {
        auth.require_admin("deleting intake rules")?;
        Ok(self
            .store
            .archive_intake_rule(auth, id, self.clock.now())
            .await?)
    }
}
