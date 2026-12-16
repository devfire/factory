use crate::ast::WorkflowDef;
use crate::error::DslError;
use sha2::{Digest, Sha256};

/// Serializes a validated [`WorkflowDef`] into canonical compact JSON.
///
/// Because `WorkflowDef.states` is a `BTreeMap` and all struct fields have fixed declaration
/// order, formatting, YAML comments, and YAML map key ordering do not affect the output.
pub fn canonical_json(def: &WorkflowDef) -> Result<String, DslError> {
    Ok(serde_json::to_string(def)?)
}

/// Computes the deterministic lowercase SHA-256 hex digest of a workflow definition.
pub fn canonical_sha256(def: &WorkflowDef) -> Result<String, DslError> {
    let json = canonical_json(def)?;
    let digest = Sha256::digest(json.as_bytes());
    Ok(hex::encode(digest))
}
