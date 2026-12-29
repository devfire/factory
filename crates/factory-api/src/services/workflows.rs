//! Saved workflows, their immutable revisions, and draft checking.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, Sha256Hex, WorkflowId};
use factory_core::model::{
    CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome, RunSummary,
    UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail, WorkflowLayout, WorkflowRevision,
    WorkflowRevisionSummary, validate_workflow_description,
};
use factory_core::ports::{Clock, WorkflowListCursor, WorkflowStore};
use factory_dsl::WorkflowDef;
use serde_json::Value;

use crate::dto::{MAX_WORKFLOW_YAML_BYTES, json_contains_nul};
use crate::error::ApiError;

/// A new saved workflow as submitted; its name comes from the YAML.
pub struct WorkflowDraft {
    pub workflow_yaml: String,
    pub description: String,
    pub layout: Option<WorkflowLayout>,
}

/// A new revision as submitted.
pub struct RevisionDraft {
    pub workflow_yaml: String,
    pub layout: Option<WorkflowLayout>,
    pub expected_revision: Option<u32>,
}

/// Either representation of a definition being edited.
pub enum DraftSource {
    Yaml(String),
    Definition(Value),
}

/// A draft that passed every check.
pub struct CheckedDraft {
    pub def: WorkflowDef,
    /// YAML generated from a [`DraftSource::Definition`].
    pub yaml: Option<String>,
    pub canonical_sha256: String,
}

/// Why a draft was refused, with whatever representation could still be
/// derived from it so an editor can stay in step with a half-built workflow.
pub struct RejectedDraft {
    pub error: ApiError,
    pub def: Option<WorkflowDef>,
    pub yaml: Option<String>,
}

impl From<ApiError> for Box<RejectedDraft> {
    fn from(error: ApiError) -> Self {
        Box::new(RejectedDraft {
            error,
            def: None,
            yaml: None,
        })
    }
}

#[allow(clippy::needless_pass_by_value)] // Used as a `map_err` argument.
fn invalid(err: impl ToString) -> ApiError {
    ApiError::unprocessable(err.to_string())
}

fn reject_nul(value: &str, field: &str) -> Result<(), ApiError> {
    crate::dto::reject_nul(value, field).map_err(ApiError::from)
}

fn check_yaml_bytes(yaml: &str) -> Result<(), ApiError> {
    reject_nul(yaml, "workflow_yaml")?;
    if yaml.trim().is_empty() || yaml.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(invalid(format!(
            "workflow_yaml must be 1..={MAX_WORKFLOW_YAML_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Checks a definition without storing anything.
pub fn check_draft(source: DraftSource) -> Result<CheckedDraft, Box<RejectedDraft>> {
    let (def, yaml, yaml_error) = match source {
        DraftSource::Yaml(text) => {
            check_yaml_bytes(&text)?;
            let def = factory_dsl::parse_str(&text).map_err(invalid)?;
            (def, None, None)
        }
        DraftSource::Definition(value) => {
            if json_contains_nul(&value) {
                return Err(invalid("def must not contain NUL bytes").into());
            }
            let def: WorkflowDef = serde_json::from_value(value).map_err(invalid)?;
            match factory_dsl::to_yaml(&def) {
                Ok(yaml) => {
                    let error = check_yaml_bytes(&yaml).err();
                    (def, Some(yaml), error)
                }
                Err(err) => (def, None, Some(invalid(err))),
            }
        }
    };
    let checked = factory_dsl::validate(&def)
        .map_err(invalid)
        .and_then(|()| yaml_error.map_or(Ok(()), Err))
        .and_then(|()| factory_dsl::canonical_sha256(&def).map_err(invalid));
    match checked {
        Ok(canonical_sha256) => Ok(CheckedDraft {
            def,
            yaml,
            canonical_sha256,
        }),
        Err(error) => Err(Box::new(RejectedDraft {
            error,
            def: Some(def),
            yaml,
        })),
    }
}

/// Validates submitted YAML and layout into the name, digest and layout to store.
fn parse_yaml_and_layout(
    workflow_yaml: &str,
    layout: Option<&WorkflowLayout>,
) -> Result<(String, Sha256Hex), ApiError> {
    check_yaml_bytes(workflow_yaml)?;
    let def = factory_dsl::parse_and_validate(workflow_yaml).map_err(invalid)?;
    let sha = factory_dsl::canonical_sha256(&def).map_err(invalid)?;
    let sha = Sha256Hex::parse(&sha).map_err(invalid)?;
    if let Some(layout) = layout {
        for node_id in layout.nodes.keys() {
            reject_nul(node_id, "layout node id")?;
        }
        layout.validate(&def).map_err(invalid)?;
    }
    Ok((def.name, sha))
}

#[derive(Clone)]
pub struct WorkflowService {
    workflows: Arc<dyn WorkflowStore>,
    clock: Arc<dyn Clock>,
}

impl WorkflowService {
    #[must_use]
    pub fn new(workflows: Arc<dyn WorkflowStore>, clock: Arc<dyn Clock>) -> Self {
        Self { workflows, clock }
    }

    /// Creates a workflow and revision 1 under `(principal, key)` (admin).
    pub async fn create(
        &self,
        auth: &AuthContext,
        key: &IdempotencyKey,
        draft: WorkflowDraft,
    ) -> Result<IdempotentOutcome<WorkflowDetail>, ApiError> {
        auth.require_admin("creating workflows")?;
        validate_workflow_description(&draft.description).map_err(invalid)?;
        let (name, workflow_sha256) =
            parse_yaml_and_layout(&draft.workflow_yaml, draft.layout.as_ref())?;
        let request = CreateWorkflowRequest {
            name,
            description: draft.description,
            workflow_yaml: draft.workflow_yaml,
            workflow_sha256,
            layout: draft.layout,
        };
        Ok(self
            .workflows
            .create_workflow_idempotent(auth, key, &request, self.clock.now())
            .await?)
    }

    /// Publishes a new revision under `(principal, workflow, key)` (admin).
    pub async fn create_revision(
        &self,
        auth: &AuthContext,
        id: WorkflowId,
        key: &IdempotencyKey,
        draft: RevisionDraft,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, ApiError> {
        auth.require_admin("publishing workflow revisions")?;
        if draft.expected_revision == Some(0) {
            return Err(invalid("expected_revision must be >= 1"));
        }
        let (name, workflow_sha256) =
            parse_yaml_and_layout(&draft.workflow_yaml, draft.layout.as_ref())?;
        let request = CreateWorkflowRevisionRequest {
            name,
            workflow_yaml: draft.workflow_yaml,
            workflow_sha256,
            layout: draft.layout,
            expected_revision: draft.expected_revision,
        };
        Ok(self
            .workflows
            .create_workflow_revision_idempotent(auth, id, key, &request, self.clock.now())
            .await?)
    }

    /// Updates the description, the only mutable metadata (admin).
    pub async fn update_description(
        &self,
        auth: &AuthContext,
        id: WorkflowId,
        description: String,
    ) -> Result<Workflow, ApiError> {
        auth.require_admin("updating workflows")?;
        validate_workflow_description(&description).map_err(invalid)?;
        Ok(self
            .workflows
            .update_workflow_metadata(
                auth,
                id,
                &UpdateWorkflowMetadataRequest { description },
                self.clock.now(),
            )
            .await?)
    }

    /// Soft-deletes a workflow (admin).
    pub async fn archive(&self, auth: &AuthContext, id: WorkflowId) -> Result<(), ApiError> {
        auth.require_admin("archiving workflows")?;
        self.workflows
            .archive_workflow(auth, id, self.clock.now())
            .await?;
        Ok(())
    }

    /// Active workflows, optionally with an exact name.
    pub async fn list(
        &self,
        auth: &AuthContext,
        name: Option<&str>,
        limit: u32,
        after: Option<WorkflowListCursor>,
    ) -> Result<Vec<Workflow>, ApiError> {
        if let Some(name) = name {
            reject_nul(name, "name")?;
        }
        Ok(self
            .workflows
            .list_workflows(auth, name, limit, after)
            .await?)
    }

    pub async fn get(
        &self,
        auth: &AuthContext,
        id: WorkflowId,
    ) -> Result<WorkflowDetail, ApiError> {
        Ok(self.workflows.get_workflow(auth, id).await?)
    }

    pub async fn revisions(
        &self,
        auth: &AuthContext,
        id: WorkflowId,
        limit: u32,
        after: Option<u32>,
    ) -> Result<Vec<WorkflowRevisionSummary>, ApiError> {
        Ok(self
            .workflows
            .list_workflow_revisions(auth, id, limit, after)
            .await?)
    }

    pub async fn revision(
        &self,
        auth: &AuthContext,
        id: WorkflowId,
        revision: u32,
    ) -> Result<WorkflowRevision, ApiError> {
        Ok(self
            .workflows
            .get_workflow_revision(auth, id, revision)
            .await?)
    }

    /// Newest runs started from this saved workflow.
    pub async fn runs(
        &self,
        auth: &AuthContext,
        id: WorkflowId,
        limit: u32,
    ) -> Result<Vec<RunSummary>, ApiError> {
        Ok(self
            .workflows
            .list_runs_for_workflow(auth, id, limit)
            .await?)
    }
}
