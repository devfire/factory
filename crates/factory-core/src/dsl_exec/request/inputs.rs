//! Approval-binding verification and input/output artifact loading for task requests.

use crate::error::{DomainError, RunStoreError};
use crate::identity::AuthContext;
use crate::ids::RelativeArtifactPath;
use crate::model::{ApprovalBinding, ApprovalStatus, Artifact, ClaimedTask};
use crate::ports::{ArtifactStore, RunQueryStore};

pub(super) async fn verify_approval_binding(
    store: &dyn RunQueryStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
) -> Result<Artifact, RunStoreError> {
    // The binding carried in task input is untrusted: it must match an
    // Approved approval recorded in the store for this run. When the input
    // carries no binding (a task reached via a path other than the
    // `on_approve` edge, e.g. a catch loop back to an approved task), fall
    // back to the store's latest approved binding instead of failing.
    let input_binding: Option<ApprovalBinding> = match claimed.task.input_json.get("binding") {
        Some(binding_val) => Some(serde_json::from_value(binding_val.clone()).map_err(|e| {
            RunStoreError::Decode {
                entity: "approval_binding",
                message: e.to_string(),
                source: Some(Box::new(e)),
            }
        })?),
        None => None,
    };

    let auth = AuthContext::system_for_tenant(claimed.tenant_id);
    let approval = store
        .get_latest_approval(&auth, claimed.run.id)
        .await?
        .ok_or_else(|| {
            RunStoreError::Domain(DomainError::ApprovalBindingMismatch {
                reason: format!("no approval request found for run `{}`", claimed.run.id),
            })
        })?;
    let binding = input_binding.unwrap_or_else(|| approval.binding.clone());
    if approval.run_id != claimed.run.id {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "approval belongs to a different run".to_owned(),
            },
        ));
    }
    if approval.status != ApprovalStatus::Approved {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: format!("approval `{}` is not approved", approval.id),
            },
        ));
    }
    if approval.binding != binding {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "approval binding does not match task input binding".to_owned(),
            },
        ));
    }
    if binding.base_commit_sha != claimed.run.base_commit_sha {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "base_commit_sha changed since approval".to_owned(),
            },
        ));
    }
    if binding.workflow_sha256 != claimed.run.workflow_sha256 {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "workflow_sha256 changed since approval".to_owned(),
            },
        ));
    }
    let plan_artifact = artifacts
        .get_artifact(&auth, binding.plan_artifact_id)
        .await?;
    if plan_artifact.run_id != claimed.run.id {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "plan artifact belongs to a different run".to_owned(),
            },
        ));
    }
    if plan_artifact.sha256 != binding.plan_sha256 {
        return Err(RunStoreError::Domain(
            DomainError::ApprovalBindingMismatch {
                reason: "plan artifact sha256 does not match approval binding".to_owned(),
            },
        ));
    }
    Ok(plan_artifact)
}

pub(super) async fn load_extra_inputs(
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    inputs: &[String],
    out: &mut Vec<(RelativeArtifactPath, Vec<u8>)>,
) -> Result<(), RunStoreError> {
    if inputs.is_empty() {
        return Ok(());
    }
    let auth = AuthContext::system_for_tenant(claimed.tenant_id);
    let summaries = artifacts
        .list_artifact_summaries(&auth, claimed.run.id)
        .await?;
    for path_str in inputs {
        let rel = RelativeArtifactPath::parse(path_str)?;
        if out.iter().any(|(existing, _)| existing == &rel) {
            continue;
        }
        let summary = summaries
            .iter()
            .rev()
            .find(|s| s.logical_path == rel)
            .ok_or_else(|| RunStoreError::InvalidTransition {
                reason: format!("required input artifact `{path_str}` not found for run"),
            })?;
        let full = artifacts.get_artifact(&auth, summary.id).await?;
        out.push((full.logical_path, full.body));
    }
    Ok(())
}

pub(super) fn parse_artifact_paths(
    paths: &[String],
) -> Result<Vec<RelativeArtifactPath>, RunStoreError> {
    paths
        .iter()
        .map(|p| RelativeArtifactPath::parse(p).map_err(RunStoreError::from))
        .collect()
}
