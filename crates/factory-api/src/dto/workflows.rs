use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use factory_core::ids::WorkflowId;
use factory_core::model::RunSummary;
use factory_core::model::{
    NodePosition, RunWorkflowSource, Viewport, Workflow, WorkflowDetail, WorkflowLayout,
    WorkflowRevision, WorkflowRevisionSummary,
};
use factory_dsl::WorkflowDef;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::dto::RunStatusResponse;
use crate::dto::requests::reject_nul;
use crate::dto::{
    LlmProviderBindingResponse, MAX_WORKFLOW_NAME_BYTES, MAX_WORKFLOW_YAML_BYTES,
    McpBindingResponse, ValidationError,
};
use crate::error::ProblemDetails;
use crate::services::resource_stream::WorkflowPageSnapshot;
use crate::services::runs::WorkflowSnapshot;
use crate::services::workflows::{RevisionDraft, WorkflowDraft};

pub const DEFAULT_WORKFLOWS_LIST_LIMIT: u32 = 50;
pub const MAX_WORKFLOWS_LIST_LIMIT: u32 = 200;

/// Validates mutually exclusive saved vs inline workflow fields on `POST /v1/runs`.
pub(crate) fn resolve_run_workflow_source(
    workflow_id: Option<Uuid>,
    workflow_revision: Option<u32>,
    workflow_name: Option<String>,
    workflow_yaml: Option<String>,
) -> Result<RunWorkflowSource, ValidationError> {
    match (workflow_id, workflow_revision, workflow_name, workflow_yaml) {
        (Some(_), _, Some(_), _) | (Some(_), _, _, Some(_)) => Err(ValidationError::Invalid(
            "workflow_id is mutually exclusive with workflow_name and workflow_yaml".to_owned(),
        )),
        (None, Some(_), _, _) => Err(ValidationError::Invalid(
            "workflow_revision requires workflow_id".to_owned(),
        )),
        (Some(id), revision, None, None) => {
            if revision == Some(0) {
                return Err(ValidationError::Invalid(
                    "workflow_revision must be >= 1".to_owned(),
                ));
            }
            Ok(RunWorkflowSource::Saved {
                workflow_id: WorkflowId::from_uuid(id),
                revision,
            })
        }
        (None, None, workflow_name, Some(workflow_yaml)) => {
            reject_nul(&workflow_yaml, "workflow_yaml")?;
            if workflow_yaml.trim().is_empty() || workflow_yaml.len() > MAX_WORKFLOW_YAML_BYTES {
                return Err(ValidationError::Invalid(format!(
                    "workflow_yaml must be 1..={MAX_WORKFLOW_YAML_BYTES} bytes"
                )));
            }
            let def = factory_dsl::parse_and_validate(&workflow_yaml)
                .map_err(|err| ValidationError::Invalid(err.to_string()))?;
            let workflow_name = match workflow_name {
                Some(workflow_name) => {
                    reject_nul(&workflow_name, "workflow_name")?;
                    if workflow_name.chars().any(char::is_control) {
                        return Err(ValidationError::Invalid(
                            "workflow_name must not contain control characters".to_owned(),
                        ));
                    }
                    if workflow_name.trim().is_empty()
                        || workflow_name.len() > MAX_WORKFLOW_NAME_BYTES
                    {
                        return Err(ValidationError::Invalid(format!(
                            "workflow_name must be 1..={MAX_WORKFLOW_NAME_BYTES} bytes"
                        )));
                    }
                    if workflow_name != def.name {
                        return Err(ValidationError::Invalid(format!(
                            "workflow_name `{workflow_name}` does not match workflow definition name `{}`",
                            def.name
                        )));
                    }
                    workflow_name
                }
                None => def.name,
            };
            Ok(RunWorkflowSource::Inline {
                workflow_name,
                workflow_yaml,
            })
        }
        (None, None, _, _) => Err(ValidationError::Invalid(
            "provide either workflow_id or workflow_yaml".to_owned(),
        )),
    }
}

/// 2D node position in the visual workflow editor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodePositionDto {
    #[schema(minimum = -100_000, maximum = 100_000)]
    pub x: f64,
    #[schema(minimum = -100_000, maximum = 100_000)]
    pub y: f64,
}

/// Optional pan/zoom viewport in the visual workflow editor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewportDto {
    #[schema(minimum = -100_000, maximum = 100_000)]
    pub x: f64,
    #[schema(minimum = -100_000, maximum = 100_000)]
    pub y: f64,
    #[schema(minimum = 0.1, maximum = 4)]
    pub zoom: f64,
}

/// Visual layout metadata stored outside `WorkflowDef`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowLayoutDto {
    #[serde(default)]
    pub nodes: BTreeMap<String, NodePositionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<ViewportDto>,
}

impl From<WorkflowLayoutDto> for WorkflowLayout {
    fn from(dto: WorkflowLayoutDto) -> Self {
        Self {
            nodes: dto
                .nodes
                .into_iter()
                .map(|(k, v)| (k, NodePosition { x: v.x, y: v.y }))
                .collect(),
            viewport: dto.viewport.map(|v| Viewport {
                x: v.x,
                y: v.y,
                zoom: v.zoom,
            }),
        }
    }
}

impl From<WorkflowLayout> for WorkflowLayoutDto {
    fn from(layout: WorkflowLayout) -> Self {
        Self {
            nodes: layout
                .nodes
                .into_iter()
                .map(|(k, v)| (k, NodePositionDto { x: v.x, y: v.y }))
                .collect(),
            viewport: layout.viewport.map(|v| ViewportDto {
                x: v.x,
                y: v.y,
                zoom: v.zoom,
            }),
        }
    }
}

/// Request body for `POST /v1/workflows`. Workflow `name` is derived from the YAML `name` field.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkflowApiRequest {
    /// At most 65536 bytes.
    #[schema(min_length = 1, max_length = 65_536)]
    pub workflow_yaml: String,
    /// At most 4096 bytes.
    #[serde(default)]
    #[schema(max_length = 4096)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<WorkflowLayoutDto>,
}

impl From<CreateWorkflowApiRequest> for WorkflowDraft {
    fn from(body: CreateWorkflowApiRequest) -> Self {
        Self {
            workflow_yaml: body.workflow_yaml,
            description: body.description,
            layout: body.layout.map(WorkflowLayout::from),
        }
    }
}

/// Request body for `POST /v1/workflows/{workflow_id}/revisions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkflowRevisionApiRequest {
    /// At most 65536 bytes.
    #[schema(min_length = 1, max_length = 65_536)]
    pub workflow_yaml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<WorkflowLayoutDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1)]
    pub expected_revision: Option<u32>,
}

impl From<CreateWorkflowRevisionApiRequest> for RevisionDraft {
    fn from(body: CreateWorkflowRevisionApiRequest) -> Self {
        Self {
            workflow_yaml: body.workflow_yaml,
            layout: body.layout.map(WorkflowLayout::from),
            expected_revision: body.expected_revision,
        }
    }
}

/// Request body for `PATCH /v1/workflows/{workflow_id}` (`description` only; `name` is immutable).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateWorkflowMetadataApiRequest {
    /// At most 4096 bytes.
    #[schema(max_length = 4096)]
    pub description: String,
}

/// Wire representation of a saved `Workflow`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowResponse {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub latest_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Workflow> for WorkflowResponse {
    fn from(w: Workflow) -> Self {
        Self {
            id: w.id.as_uuid(),
            name: w.name,
            description: w.description,
            latest_revision: w.latest_revision,
            archived_at: w.archived_at,
            created_by: w.created_by,
            created_at: w.created_at,
            updated_at: w.updated_at,
        }
    }
}

/// Response body for `GET /v1/workflows`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowListResponse {
    pub workflows: Vec<WorkflowResponse>,
    /// Opaque cursor for the next page, or `None` when this is the last page.
    pub next_cursor: Option<String>,
}

/// Wire representation of a workflow revision summary (without YAML/layout).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowRevisionSummaryResponse {
    pub revision: u32,
    pub workflow_sha256: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl From<WorkflowRevisionSummary> for WorkflowRevisionSummaryResponse {
    fn from(r: WorkflowRevisionSummary) -> Self {
        Self {
            revision: r.revision,
            workflow_sha256: r.workflow_sha256.as_str().to_owned(),
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

/// Response body for `GET /v1/workflows/{workflow_id}/revisions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowRevisionListResponse {
    pub revisions: Vec<WorkflowRevisionSummaryResponse>,
    /// Opaque cursor for the next page, or `None` when this is the last page.
    pub next_cursor: Option<String>,
}

/// Wire representation of a full immutable `WorkflowRevision`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowRevisionResponse {
    pub workflow_id: Uuid,
    pub revision: u32,
    pub workflow_yaml: String,
    pub workflow_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<WorkflowLayoutDto>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl From<WorkflowRevision> for WorkflowRevisionResponse {
    fn from(r: WorkflowRevision) -> Self {
        Self {
            workflow_id: r.workflow_id.as_uuid(),
            revision: r.revision,
            workflow_yaml: r.workflow_yaml,
            workflow_sha256: r.workflow_sha256.as_str().to_owned(),
            layout: r.layout.map(WorkflowLayoutDto::from),
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

/// Response body for `POST /v1/workflows` and `GET /v1/workflows/{workflow_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowDetailResponse {
    pub workflow: WorkflowResponse,
    pub revision: WorkflowRevisionResponse,
}

impl From<WorkflowDetail> for WorkflowDetailResponse {
    fn from(d: WorkflowDetail) -> Self {
        Self {
            workflow: WorkflowResponse::from(d.workflow),
            revision: WorkflowRevisionResponse::from(d.revision),
        }
    }
}

/// Response body for `GET /v1/workflows/{workflow_id}/events/stream` snapshots:
/// one saved workflow with its bindings, as its page renders them.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowPageResponse {
    pub detail: WorkflowDetailResponse,
    pub mcp_bindings: Vec<McpBindingResponse>,
    pub llm_bindings: Vec<LlmProviderBindingResponse>,
}

impl From<WorkflowPageSnapshot> for WorkflowPageResponse {
    fn from(s: WorkflowPageSnapshot) -> Self {
        Self {
            detail: WorkflowDetailResponse::from(s.detail),
            mcp_bindings: s
                .mcp_bindings
                .iter()
                .map(McpBindingResponse::from)
                .collect(),
            llm_bindings: s
                .llm_bindings
                .iter()
                .map(LlmProviderBindingResponse::from)
                .collect(),
        }
    }
}

/// Request body for `POST /v1/workflows/convert`: exactly one of the two
/// representations of a draft.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConvertWorkflowApiRequest {
    /// Workflow YAML, at most 65536 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 65_536)]
    pub yaml: Option<String>,
    /// Workflow definition as a JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub def: Option<Value>,
}

/// A draft that passed every check, in its other representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ConvertWorkflowApiResponse {
    pub valid: bool,
    /// The parsed definition.
    #[schema(value_type = Object)]
    pub def: WorkflowDef,
    /// YAML generated from a `def` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
    pub canonical_sha256: String,
}

/// Problem details of a refused draft plus whatever representation could still
/// be derived from it, so an editor can stay in step with a half-built
/// workflow.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowDraftProblem {
    #[serde(flatten)]
    pub problem: ProblemDetails,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub def: Option<WorkflowDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
}

/// One run of an inline workflow snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SnapshotRunResponse {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<Uuid>,
    pub workflow_name: String,
    pub status: RunStatusResponse,
    pub transitions_count: u32,
    pub cost_micros_usd: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<RunSummary> for SnapshotRunResponse {
    fn from(run: RunSummary) -> Self {
        Self {
            id: run.id.as_uuid(),
            workflow_id: run.workflow_id.map(|id| id.as_uuid()),
            workflow_name: run.workflow_name,
            status: run.status.into(),
            transitions_count: run.transitions_count,
            cost_micros_usd: run.cost_usd.as_micros(),
            created_at: run.created_at,
            updated_at: run.updated_at,
        }
    }
}

/// An inline workflow definition as recorded by the runs that used it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WorkflowSnapshotResponse {
    pub workflow_sha256: String,
    pub name: String,
    pub workflow_yaml: String,
    /// Runs of this definition, newest first.
    pub runs: Vec<SnapshotRunResponse>,
}

impl From<WorkflowSnapshot> for WorkflowSnapshotResponse {
    fn from(snapshot: WorkflowSnapshot) -> Self {
        Self {
            workflow_sha256: snapshot.sha256.as_str().to_owned(),
            name: snapshot.name,
            workflow_yaml: snapshot.workflow_yaml,
            runs: snapshot
                .runs
                .into_iter()
                .map(SnapshotRunResponse::from)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ValidationError, resolve_run_workflow_source};
    use factory_core::model::RunWorkflowSource;

    const WALKING_SKELETON_YAML: &str = include_str!("../../../../examples/walking-skeleton.yaml");

    #[test]
    fn inline_run_without_workflow_name_derives_it_from_yaml() {
        let source =
            resolve_run_workflow_source(None, None, None, Some(WALKING_SKELETON_YAML.to_owned()))
                .expect("yaml-only inline source resolves");
        assert_eq!(
            source,
            RunWorkflowSource::Inline {
                workflow_name: "walking-skeleton".to_owned(),
                workflow_yaml: WALKING_SKELETON_YAML.to_owned(),
            }
        );
    }

    #[test]
    fn inline_run_with_mismatched_workflow_name_is_rejected() {
        let err = resolve_run_workflow_source(
            None,
            None,
            Some("plan-review-loop".to_owned()),
            Some(WALKING_SKELETON_YAML.to_owned()),
        )
        .expect_err("mismatched name must be rejected");
        assert_eq!(
            err,
            ValidationError::Invalid(
                "workflow_name `plan-review-loop` does not match workflow definition name `walking-skeleton`"
                    .to_owned()
            )
        );
    }

    #[test]
    fn workflow_name_alone_without_yaml_is_rejected() {
        let err =
            resolve_run_workflow_source(None, None, Some("walking-skeleton".to_owned()), None)
                .expect_err("name without yaml must be rejected");
        assert_eq!(
            err,
            ValidationError::Invalid("provide either workflow_id or workflow_yaml".to_owned())
        );
    }
}
