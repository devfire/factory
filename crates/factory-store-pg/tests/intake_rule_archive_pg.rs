//! Regression test for #245: an intake rule must be disableable after its
//! workflow has been archived, but re-enabling it must still be refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::IntakeStoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::ids::IdempotencyKey;
use factory_core::intake::{
    IntakeRulePatch, IntakeRuleStore, NewIntakeRule, TriggerFilter, WorkPriority,
};
use factory_core::model::{CreateWorkflowRequest, LimitCeiling};
use factory_core::ports::WorkflowStore;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_store_pg::PgStore;
use sqlx::PgPool;

mod common;

use common::test_auth;

const WORKFLOW: &str =
    "version: \"1\"\nname: sweep\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

#[sqlx::test(migrations = "./migrations")]
async fn rule_can_be_disabled_after_workflow_archived_but_not_reenabled(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 777,
                account_id: 777,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            now,
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 77700,
                owner: conn.account_login,
                name: "app".to_owned(),
                clone_url: "https://github.com/acme/app.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Members,
                    ..RepositorySettings::default()
                },
            },
            now,
        )
        .await
        .unwrap();

    let (_, sha) = factory_core::dsl_exec::parse_workflow(WORKFLOW).unwrap();
    let workflow = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("rule-archive-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "sweep".to_owned(),
                description: String::new(),
                workflow_yaml: WORKFLOW.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow;

    let rule = store
        .create_intake_rule(
            &auth,
            &NewIntakeRule {
                repository_id: repo.id,
                name: "rule".to_owned(),
                enabled: true,
                filter: TriggerFilter::GithubIssueLabeled {
                    label: "factory".to_owned(),
                },
                workflow_id: workflow.id,
                target_ref: "HEAD".to_owned(),
                priority: WorkPriority::Normal,
                prompt_template: String::new(),
                verify_command: Vec::new(),
                limits: LimitCeiling::default(),
                triage_config_json: serde_json::json!({"mode": "none"}),
            },
            now,
        )
        .await
        .unwrap();

    store
        .archive_workflow(&auth, workflow.id, now)
        .await
        .unwrap();

    // Disabling works even though the workflow is archived.
    let disabled = store
        .update_intake_rule(
            &auth,
            rule.id,
            &IntakeRulePatch {
                enabled: Some(false),
                ..IntakeRulePatch::default()
            },
            now,
        )
        .await
        .unwrap();
    assert!(!disabled.enabled);

    // Re-enabling is still refused.
    let reenable = store
        .update_intake_rule(
            &auth,
            rule.id,
            &IntakeRulePatch {
                enabled: Some(true),
                ..IntakeRulePatch::default()
            },
            now,
        )
        .await;
    assert!(
        matches!(reenable, Err(IntakeStoreError::WorkflowArchived(_))),
        "{reenable:?}"
    );
}
