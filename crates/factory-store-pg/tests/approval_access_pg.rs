//! Regression test for #336: a repository limited to admins must refuse
//! approval decisions from regular members, and its sole admin must still
//! be able to decide their own run (separation of duties counts only
//! members whom `run_access` permits).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::RunStoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{IdentityStore, TenantRole};
use factory_core::ids::{
    ExternalExecutionId, IdempotencyKey, RelativeArtifactPath, StateName, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, ApprovalStatus, AttemptKind, CreateRunRequest, RunLimits,
    RunStatus, RunTarget, RunWorkflowSource,
};
use factory_core::ports::{
    CompleteTaskTransition, LeaseFence, NewWorkspaceRevision, NextRunAction, PutArtifactRequest,
    RunControlStore, RunQueryStore, RunWorkerStore,
};
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::time::Duration;

mod common;

use common::test_auth;

#[sqlx::test(migrations = "./migrations")]
async fn admins_only_repository_refuses_member_decisions(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 779,
                account_id: 779,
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
                forge_repository_id: 77900,
                owner: conn.account_login.clone(),
                name: "app".to_owned(),
                clone_url: "https://github.com/acme/app.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Admins,
                    ..RepositorySettings::default()
                },
            },
            now,
        )
        .await
        .unwrap();

    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: RunTarget::Repository(repo.id),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("approval-access-run").unwrap(),
            &req,
            now,
        )
        .await
        .unwrap()
        .into_inner();

    let claimed = store
        .claim_next_task(
            &WorkerId::parse("worker-a").unwrap(),
            Duration::from_secs(60),
            now,
        )
        .await
        .unwrap()
        .expect("the run's first task must be claimable");
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ext_id,
            AttemptKind::Agent,
            now,
        )
        .await
        .unwrap();
    let artifact = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                output_json: serde_json::json!({ "exit_code": 0 }),
                output_revision: Some(NewWorkspaceRevision {
                    repo_url: run.repo_url.clone(),
                    base_commit_sha: run.base_commit_sha.clone(),
                    revision_ref: "refs/factory/rev-1".to_owned(),
                    parent_revision_id: claimed.task.input_revision_id,
                }),
                artifacts: Vec::new(),
                active_seconds_delta: 5,
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("WaitForApproval").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: artifact.id,
                        plan_sha256: artifact.sha256.clone(),
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Approve plan?".to_owned(),
                    timeout: Duration::from_secs(3600),
                    use_output_revision: true,
                },
            },
            now,
        )
        .await
        .unwrap();

    let waiting = store.get_run(&auth, run.id).await.unwrap();
    let RunStatus::WaitingApproval { approval_id } = waiting.status else {
        panic!("run must wait for approval, got {:?}", waiting.status);
    };

    let bob_id = store
        .grant_tenant_access("legacy", "github", "999001", TenantRole::Member, now)
        .await
        .unwrap();
    let bob = factory_core::identity::AuthContext {
        user_id: bob_id,
        role: TenantRole::Member,
        login: "bob".to_owned(),
        ..auth.clone()
    };
    let member_err = store
        .decide_approval_idempotent(
            &bob,
            &IdempotencyKey::parse("member-approve").unwrap(),
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(member_err, RunStoreError::Forbidden { .. }),
        "{member_err:?}"
    );
    let still_waiting = store.get_run(&auth, run.id).await.unwrap();
    assert!(matches!(
        still_waiting.status,
        RunStatus::WaitingApproval { .. }
    ));

    // The run's creator is the tenant's only admin; separation of duties
    // must not block them just because a refused member exists.
    let approval = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("admin-approve").unwrap(),
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap();
    assert_eq!(approval.into_inner().status, ApprovalStatus::Approved);
}
