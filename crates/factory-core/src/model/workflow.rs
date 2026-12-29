use crate::error::DomainError;
use crate::ids::{Sha256Hex, WorkflowId};
use chrono::{DateTime, Utc};
use factory_dsl::WorkflowDef;
use factory_dsl::validate::MAX_STATES;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum accepted workflow description length in bytes (4 KiB).
pub const MAX_WORKFLOW_DESCRIPTION_BYTES: usize = 4 * 1024;
/// Maximum accepted serialized workflow layout JSON size in bytes (32 KiB).
pub const MAX_WORKFLOW_LAYOUT_BYTES: usize = 32 * 1024;
/// Maximum rows fetched by workflow/revision list queries: the API page
/// limit (200) plus one pad row, so a `limit + 1` fetch can tell whether a
/// further page exists.
pub const MAX_WORKFLOWS_PAGE_QUERY: u32 = 201;

pub const MIN_COORD: f64 = -100_000.0;
pub const MAX_COORD: f64 = 100_000.0;
pub const MIN_ZOOM: f64 = 0.1;
pub const MAX_ZOOM: f64 = 4.0;

/// 2D canvas coordinates for a single workflow state node.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NodePosition {
    pub x: f64,
    pub y: f64,
}

/// Optional saved pan/zoom viewport for the visual editor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Viewport {
    pub x: f64,
    pub y: f64,
    pub zoom: f64,
}

/// Visual layout metadata stored outside `WorkflowDef` so moving nodes never
/// mutates `canonical_sha256` or approval bindings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkflowLayout {
    pub nodes: BTreeMap<String, NodePosition>,
    pub viewport: Option<Viewport>,
}

impl WorkflowLayout {
    /// Validates layout size, finite bounds, node count, and state membership.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidWorkflow`] if any coordinate, zoom factor,
    /// node count, serialized byte size, or state key is invalid.
    pub fn validate(&self, def: &WorkflowDef) -> Result<(), DomainError> {
        if self.nodes.len() > MAX_STATES {
            return Err(DomainError::InvalidWorkflow {
                reason: format!("workflow layout exceeds maximum of {MAX_STATES} nodes"),
            });
        }
        let encoded_len = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidWorkflow {
                reason: format!("failed to serialize workflow layout: {err}"),
            })?
            .len();
        if encoded_len > MAX_WORKFLOW_LAYOUT_BYTES {
            return Err(DomainError::InvalidWorkflow {
                reason: format!(
                    "workflow layout exceeds maximum size of {MAX_WORKFLOW_LAYOUT_BYTES} bytes"
                ),
            });
        }
        for (state, pos) in &self.nodes {
            if !def.states.contains_key(state) {
                return Err(DomainError::InvalidWorkflow {
                    reason: format!("workflow layout references unknown state `{state}`"),
                });
            }
            check_coord(&format!("nodes.{state}.x"), pos.x)?;
            check_coord(&format!("nodes.{state}.y"), pos.y)?;
        }
        if let Some(vp) = self.viewport {
            check_coord("viewport.x", vp.x)?;
            check_coord("viewport.y", vp.y)?;
            if !vp.zoom.is_finite() || !(MIN_ZOOM..=MAX_ZOOM).contains(&vp.zoom) {
                return Err(DomainError::InvalidWorkflow {
                    reason: format!(
                        "workflow layout viewport.zoom must be finite within {MIN_ZOOM}..={MAX_ZOOM}"
                    ),
                });
            }
        }
        Ok(())
    }
}

fn check_coord(field: &str, value: f64) -> Result<(), DomainError> {
    if !value.is_finite() || !(MIN_COORD..=MAX_COORD).contains(&value) {
        return Err(DomainError::InvalidWorkflow {
            reason: format!(
                "workflow layout {field} must be finite within {MIN_COORD}..={MAX_COORD}"
            ),
        });
    }
    Ok(())
}

/// Validates a workflow description against [`MAX_WORKFLOW_DESCRIPTION_BYTES`].
///
/// # Errors
///
/// Returns [`DomainError::InvalidWorkflow`] if `description` exceeds the byte cap.
pub fn validate_workflow_description(description: &str) -> Result<(), DomainError> {
    if description.len() > MAX_WORKFLOW_DESCRIPTION_BYTES {
        return Err(DomainError::InvalidWorkflow {
            reason: format!(
                "workflow description exceeds maximum size of {MAX_WORKFLOW_DESCRIPTION_BYTES} bytes"
            ),
        });
    }
    if description.contains('\0') {
        return Err(DomainError::InvalidWorkflow {
            reason: "workflow description must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

/// First-class saved workflow metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workflow {
    pub id: WorkflowId,
    pub name: String,
    pub description: String,
    pub latest_revision: u32,
    pub archived_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Lightweight summary of a stored workflow revision (omits YAML/layout payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowRevisionSummary {
    pub revision: u32,
    pub workflow_sha256: Sha256Hex,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Full immutable workflow revision record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkflowRevision {
    pub workflow_id: WorkflowId,
    pub revision: u32,
    pub workflow_yaml: String,
    pub workflow_sha256: Sha256Hex,
    pub layout: Option<WorkflowLayout>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Workflow metadata bundled with a revision (typically the latest).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkflowDetail {
    pub workflow: Workflow,
    pub revision: WorkflowRevision,
}

/// Request to create a new saved workflow (and its initial revision `1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateWorkflowRequest {
    pub name: String,
    pub description: String,
    pub workflow_yaml: String,
    pub workflow_sha256: Sha256Hex,
    pub layout: Option<WorkflowLayout>,
}

/// Request to publish a new immutable revision of an existing workflow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateWorkflowRevisionRequest {
    /// Parsed `def.name`, checked against the workflow's immutable `name`.
    pub name: String,
    pub workflow_yaml: String,
    pub workflow_sha256: Sha256Hex,
    pub layout: Option<WorkflowLayout>,
    pub expected_revision: Option<u32>,
}

/// Request to update mutable workflow metadata (`description` only; `name` is immutable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateWorkflowMetadataRequest {
    pub description: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_dsl::parse_and_validate;

    const MINIMAL: &str =
        "version: \"1\"\nname: demo\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

    #[test]
    fn layout_validation_accepts_valid_and_rejects_bad_inputs() {
        let def = parse_and_validate(MINIMAL).unwrap();
        let mut nodes = BTreeMap::new();
        nodes.insert("Done".to_owned(), NodePosition { x: 10.0, y: -20.5 });
        let valid = WorkflowLayout {
            nodes,
            viewport: Some(Viewport {
                x: 0.0,
                y: 0.0,
                zoom: 1.0,
            }),
        };
        assert!(valid.validate(&def).is_ok());

        let mut unknown = valid.clone();
        unknown
            .nodes
            .insert("Ghost".to_owned(), NodePosition { x: 0.0, y: 0.0 });
        assert!(unknown.validate(&def).is_err());

        let mut nan_node = WorkflowLayout::default();
        nan_node.nodes.insert(
            "Done".to_owned(),
            NodePosition {
                x: f64::NAN,
                y: 0.0,
            },
        );
        assert!(nan_node.validate(&def).is_err());

        let mut oob_coord = WorkflowLayout::default();
        oob_coord.nodes.insert(
            "Done".to_owned(),
            NodePosition {
                x: 100_000.1,
                y: 0.0,
            },
        );
        assert!(oob_coord.validate(&def).is_err());

        let bad_zoom = WorkflowLayout {
            nodes: BTreeMap::new(),
            viewport: Some(Viewport {
                x: 0.0,
                y: 0.0,
                zoom: 4.5,
            }),
        };
        assert!(bad_zoom.validate(&def).is_err());

        assert!(validate_workflow_description(&"a".repeat(MAX_WORKFLOW_DESCRIPTION_BYTES)).is_ok());
        assert!(
            validate_workflow_description(&"a".repeat(MAX_WORKFLOW_DESCRIPTION_BYTES + 1)).is_err()
        );
        assert!(validate_workflow_description("bad\0desc").is_err());
    }
}
