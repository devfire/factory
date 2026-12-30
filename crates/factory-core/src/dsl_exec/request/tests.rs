use super::*;
use crate::error::RunStoreError;
use crate::ids::{ApprovalId, ArtifactId, RelativeArtifactPath, RunId, Sha256Hex, StateName};
use crate::model::ApprovalRequest;
use crate::test_support::{StubArtifactStore, StubRunQueryStore, test_claimed_task};
use async_trait::async_trait;
use chrono::Utc;

struct FakeStore {
    latest_approval: Option<ApprovalRequest>,
}

#[async_trait]
impl StubRunQueryStore for FakeStore {
    async fn get_latest_approval(
        &self,
        _: &crate::identity::AuthContext,
        _run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, RunStoreError> {
        Ok(self.latest_approval.clone())
    }
}

struct FakeArtifacts {
    artifact: Artifact,
}

#[async_trait]
impl StubArtifactStore for FakeArtifacts {
    async fn get_artifact(
        &self,
        _: &crate::identity::AuthContext,
        _: ArtifactId,
    ) -> Result<Artifact, RunStoreError> {
        Ok(self.artifact.clone())
    }
}

fn fixture() -> (ClaimedTask, ApprovalBinding, Artifact) {
    let now = Utc::now();
    let mut claimed = test_claimed_task(now);
    claimed.run.workflow_yaml = "yaml".to_owned();
    claimed.run.workflow_sha256 = Sha256Hex::digest_bytes(b"yaml");
    claimed.task.state_name = StateName::parse("Implement").unwrap();
    let plan_sha256 = Sha256Hex::digest_bytes(b"plan");
    let binding = ApprovalBinding {
        plan_artifact_id: ArtifactId::new(),
        plan_sha256: plan_sha256.clone(),
        base_commit_sha: claimed.run.base_commit_sha.clone(),
        workflow_sha256: claimed.run.workflow_sha256.clone(),
    };
    claimed.task.input_json = serde_json::json!({ "binding": binding });
    let artifact = Artifact {
        id: binding.plan_artifact_id,
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
        content_type: "text/markdown".to_owned(),
        sha256: plan_sha256,
        body: b"plan".to_vec(),
        created_at: now,
    };
    (claimed, binding, artifact)
}

fn approved_request(claimed: &ClaimedTask, binding: &ApprovalBinding) -> ApprovalRequest {
    let now = Utc::now();
    ApprovalRequest {
        id: ApprovalId::new(),
        run_id: claimed.run.id,
        task_id: claimed.task.id,
        binding: binding.clone(),
        prompt: "approve?".to_owned(),
        status: ApprovalStatus::Approved,
        reviewer: Some("reviewer".to_owned()),
        feedback: None,
        created_at: now,
        expires_at: now + chrono::Duration::hours(1),
        resolved_at: Some(now),
    }
}

#[tokio::test]
async fn missing_approval_in_store_is_rejected() {
    let (claimed, _, artifact) = fixture();
    let store = FakeStore {
        latest_approval: None,
    };
    let artifacts = FakeArtifacts { artifact };
    let err = verify_approval_binding(&store, &artifacts, &claimed)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        RunStoreError::Domain(DomainError::ApprovalBindingMismatch { .. })
    ));
}

#[tokio::test]
async fn malformed_binding_is_a_permanent_failure() {
    let (mut claimed, _, artifact) = fixture();
    claimed.task.input_json = serde_json::json!({ "binding": { "plan_sha256": 1 } });
    let store = FakeStore {
        latest_approval: None,
    };
    let artifacts = FakeArtifacts { artifact };
    let err = verify_approval_binding(&store, &artifacts, &claimed)
        .await
        .unwrap_err();
    assert!(matches!(err, RunStoreError::Decode { .. }), "{err}");
    assert!(!err.is_transient());
}

#[tokio::test]
async fn approved_matching_approval_is_accepted() {
    let (claimed, binding, artifact) = fixture();
    let store = FakeStore {
        latest_approval: Some(approved_request(&claimed, &binding)),
    };
    let artifacts = FakeArtifacts { artifact };
    let verified = verify_approval_binding(&store, &artifacts, &claimed)
        .await
        .unwrap();
    assert_eq!(verified.id, binding.plan_artifact_id);
}

#[test]
fn prompt_template_does_not_reexpand_substituted_values() {
    let (mut claimed, _, _) = fixture();
    claimed.run.prompt = "{{input.approval_feedback}}".to_owned();
    claimed.task.input_json = serde_json::json!({ "approval_feedback": "FEEDBACK" });
    assert_eq!(
        render_prompt_template("{{run.prompt}}", &claimed),
        "{{input.approval_feedback}}"
    );
}

#[tokio::test]
async fn plan_artifact_from_another_run_is_rejected() {
    let (claimed, binding, mut artifact) = fixture();
    artifact.run_id = RunId::new();
    let store = FakeStore {
        latest_approval: Some(approved_request(&claimed, &binding)),
    };
    let artifacts = FakeArtifacts { artifact };
    let err = verify_approval_binding(&store, &artifacts, &claimed)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        RunStoreError::Domain(DomainError::ApprovalBindingMismatch { .. })
    ));
}

#[test]
fn publish_ref_is_scoped_to_the_attempt() {
    let (mut claimed, _, _) = fixture();
    let first = task_publish_ref(&claimed, true);
    claimed.lease_epoch = claimed.lease_epoch.next();
    assert_ne!(first, task_publish_ref(&claimed, true));
}

#[tokio::test]
async fn merged_environment_over_the_cap_is_refused_before_launch() {
    let (mut claimed, _, artifact) = fixture();
    let artifacts = FakeArtifacts { artifact };
    for i in 0..40 {
        claimed
            .run
            .environment
            .insert(format!("REPO_{i}"), "x".to_owned());
    }
    let mut env = std::collections::BTreeMap::new();
    for i in 0..40 {
        env.insert(format!("STEP_{i}"), "x".to_owned());
    }
    let action = CommandAction {
        argv: vec!["true".to_owned()],
        env,
        workspace: WorkspaceAccess::ReadOnly,
        network: NetworkPolicy::Disabled,
        max_output_bytes: None,
        inputs: Vec::new(),
        outputs: Vec::new(),
        publish_revision: false,
    };
    let Err(err) = prepare_command_action(&artifacts, &claimed, Some(1024), &action).await else {
        panic!("merged environment over the cap must be refused");
    };
    assert!(
        matches!(
            err,
            RunStoreError::Domain(DomainError::InvalidWorkflow { .. })
        ),
        "{err}"
    );
}

#[test]
fn change_request_body_is_not_truncated_below_the_validated_cap() {
    let (claimed, _, _) = fixture();
    let body = "x".repeat(MAX_TEXT_LEN);
    let action = GitPublishAction {
        network: NetworkPolicy::Enabled,
        change_request_base: Some("main".to_owned()),
        change_request_title: Some("t".to_owned()),
        change_request_body: Some(body.clone()),
    };
    let prepared = prepare_git_publish_action(&claimed, &action).unwrap();
    assert_eq!(prepared.change_request.unwrap().body(), body);
}

#[tokio::test]
async fn build_task_harness_request_preserves_run_base_commit_distinct_from_input_commit() {
    let (mut claimed, _, artifact) = fixture();
    let base_sha = claimed.run.base_commit_sha.clone();
    let ahead_sha = crate::ids::CommitSha::parse(&"b".repeat(40)).unwrap();
    assert_ne!(base_sha, ahead_sha);
    claimed.input_revision = Some(crate::model::WorkspaceRevision {
        id: crate::ids::RevisionId::new(),
        run_id: claimed.run.id,
        repo_url: claimed.run.repo_url.clone(),
        base_commit_sha: ahead_sha.clone(),
        revision_ref: format!("refs/factory/runs/{}/prev", claimed.run.id),
        parent_revision_id: None,
        created_by_task_id: None,
        created_at: Utc::now(),
    });
    let store = FakeStore {
        latest_approval: None,
    };
    let artifacts = FakeArtifacts { artifact };
    let task_state = TaskState {
        action: TaskAction::GitPublish(GitPublishAction {
            network: NetworkPolicy::Enabled,
            change_request_base: Some("main".to_owned()),
            change_request_title: Some("title".to_owned()),
            change_request_body: Some("body".to_owned()),
        }),
        idempotency: None,
        retry: Vec::new(),
        catch: Vec::new(),
        next: None,
        end: true,
    };
    let req = build_task_harness_request(
        Duration::from_secs(60),
        &store,
        &artifacts,
        &claimed,
        None,
        &task_state,
        &ExternalExecutionId::fresh(),
    )
    .await
    .unwrap();
    assert_eq!(req.base_commit, base_sha);
    assert_eq!(req.input_commit, ahead_sha);
}
