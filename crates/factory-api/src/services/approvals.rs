//! Plan review and approval decisions. Separation of duties is enforced by
//! the store inside the decision transaction.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, IdempotencyKey, RunId};
use factory_core::model::{ApprovalDecision, ApprovalRequest, Artifact, IdempotentOutcome};
use factory_core::ports::{
    ApprovalDecisionAccess, ArtifactStore, Clock, RunControlStore, RunQueryStore,
};
use factory_dsl::DEFAULT_PLAN_ARTIFACT;

use crate::error::ApiError;

/// Longest approval comment or rejection feedback, in bytes as submitted.
pub const MAX_FEEDBACK_BYTES: usize = 4096;

/// Validates a decision and trims its text. A blank approval comment is no
/// comment; a rejection needs feedback.
fn normalize(decision: ApprovalDecision) -> Result<ApprovalDecision, ApiError> {
    fn checked<'a>(text: &'a str, field: &str) -> Result<&'a str, ApiError> {
        if text.contains('\0') {
            return Err(ApiError::unprocessable(format!(
                "{field} must not contain NUL bytes"
            )));
        }
        if text.len() > MAX_FEEDBACK_BYTES {
            return Err(ApiError::unprocessable(format!(
                "{field} exceeds max size of {MAX_FEEDBACK_BYTES} bytes"
            )));
        }
        Ok(text.trim())
    }
    Ok(match decision {
        ApprovalDecision::Approve { comment } => ApprovalDecision::Approve {
            comment: match comment {
                Some(c) => Some(checked(&c, "comment")?.to_owned()).filter(|c| !c.is_empty()),
                None => None,
            },
        },
        ApprovalDecision::Reject { feedback } => {
            let feedback = checked(&feedback, "feedback")?;
            if feedback.is_empty() {
                return Err(ApiError::unprocessable(
                    "feedback must not be empty when rejecting",
                ));
            }
            ApprovalDecision::Reject {
                feedback: feedback.to_owned(),
            }
        }
    })
}

#[derive(Clone)]
pub struct ApprovalService {
    control: Arc<dyn RunControlStore>,
    runs: Arc<dyn RunQueryStore>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
}

impl ApprovalService {
    #[must_use]
    pub fn new(
        control: Arc<dyn RunControlStore>,
        runs: Arc<dyn RunQueryStore>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            control,
            runs,
            artifacts,
            clock,
        }
    }

    /// The run's latest approval, if it requested one, its plan, and the run
    /// itself (whose snapshotted workflow is what the approval binds).
    /// `404` when the run has no plan.
    pub async fn plan(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<
        (
            Option<ApprovalRequest>,
            Artifact,
            factory_core::model::WorkflowRun,
        ),
        ApiError,
    > {
        let run = self.runs.get_run(auth, run_id).await?;
        let approval = self.runs.get_latest_approval(auth, run_id).await?;
        let Some(artifact) = self.plan_artifact(auth, run_id, approval.as_ref()).await? else {
            return Err(ApiError::not_found(format!(
                "no plan found for run {run_id}"
            )));
        };
        Ok((approval, artifact, run))
    }

    /// The plan of a run the caller has already loaded: the artifact `approval`
    /// is bound to, otherwise the run's latest `plan.md`. A run can finish
    /// without ever requesting approval.
    pub async fn plan_artifact(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        approval: Option<&ApprovalRequest>,
    ) -> Result<Option<Artifact>, ApiError> {
        let id = if let Some(approval) = approval {
            approval.binding.plan_artifact_id
        } else {
            let summaries = self.artifacts.list_artifact_summaries(auth, run_id).await?;
            // Summaries are in ascending chronological order.
            let Some(latest) = summaries
                .iter()
                .rev()
                .find(|a| a.logical_path.as_str() == DEFAULT_PLAN_ARTIFACT)
            else {
                return Ok(None);
            };
            latest.id
        };
        Ok(Some(self.artifacts.get_artifact(auth, id).await?))
    }

    /// Whether `auth` may decide approvals for `run_id`, and why not: the
    /// same rule the decision transaction enforces, so callers (the web
    /// UI) can hide controls the caller would be refused (#470).
    pub async fn may_decide(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<ApprovalDecisionAccess, ApiError> {
        Ok(self.runs.approval_decision_access(auth, run_id).await?)
    }

    /// Records a decision on `approval_id` and counts it, once per decision:
    /// a replayed `key` is not counted again.
    pub async fn decide(
        &self,
        auth: &AuthContext,
        key: &IdempotencyKey,
        run_id: RunId,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRequest, ApiError> {
        let decision = normalize(decision)?;
        // Unknown runs are `404`; a decision on a non-pending approval is `409`.
        self.runs.get_run(auth, run_id).await?;
        let outcome = self
            .control
            .decide_approval_idempotent(auth, key, run_id, approval_id, &decision, self.clock.now())
            .await?;
        Ok(match outcome {
            IdempotentOutcome::Created(approval) => {
                let label = match decision {
                    ApprovalDecision::Approve { .. } => "approved",
                    ApprovalDecision::Reject { .. } => "rejected",
                };
                metrics::counter!("factory_approvals_total", "decision" => label).increment(1);
                approval
            }
            IdempotentOutcome::Replayed(approval) => approval,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_are_trimmed_and_bounded() {
        let approve = |c: &str| {
            normalize(ApprovalDecision::Approve {
                comment: Some(c.to_owned()),
            })
        };
        let reject = |f: &str| {
            normalize(ApprovalDecision::Reject {
                feedback: f.to_owned(),
            })
        };
        assert_eq!(
            approve("  \n ").unwrap(),
            ApprovalDecision::Approve { comment: None }
        );
        assert_eq!(
            reject(" fix it ").unwrap(),
            ApprovalDecision::Reject {
                feedback: "fix it".to_owned()
            }
        );
        assert!(approve(&"a".repeat(MAX_FEEDBACK_BYTES)).is_ok());
        assert!(approve(&"a".repeat(MAX_FEEDBACK_BYTES + 1)).is_err());
        assert!(approve("bad\0").is_err());
        assert!(reject("bad\0").is_err());
        assert!(reject("   ").is_err());
    }
}
