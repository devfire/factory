use crate::ast::WorkflowDef;
use crate::error::{DslError, JsonError};
use sha2::{Digest, Sha256};

/// Serializes a validated [`WorkflowDef`] into canonical compact JSON.
///
/// Because `WorkflowDef.states` is a `BTreeMap` and all struct fields have fixed declaration
/// order, formatting, YAML comments, and YAML map key ordering do not affect the output.
///
/// # Errors
///
/// Returns [`DslError::CanonicalSerialize`] when `serde_json` fails to serialize `def`.
pub fn canonical_json(def: &WorkflowDef) -> Result<String, DslError> {
    // Round-trip through `Value` and normalize so the digest does not
    // depend on `serde_json/preserve_order` feature unification or on
    // the sign of zero: object keys are sorted and `-0.0` becomes `0.0`.
    let wrap = |err| DslError::CanonicalSerialize(JsonError::new(err));
    let value = serde_json::to_value(def).map_err(wrap)?;
    serde_json::to_string(&normalize(value)).map_err(wrap)
}

fn normalize(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> =
                map.into_iter().map(|(k, v)| (k, normalize(v))).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(normalize).collect()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && f == 0.0
            {
                return Value::Number(0.into());
            }
            Value::Number(n)
        }
        Value::Null | Value::Bool(_) | Value::String(_) => value,
    }
}

/// Computes the deterministic lowercase SHA-256 hex digest of a workflow definition.
///
/// # Errors
///
/// Returns [`DslError::CanonicalSerialize`] when canonical serialization of `def`
/// fails (see [`canonical_json`]).
pub fn canonical_sha256(def: &WorkflowDef) -> Result<String, DslError> {
    let json = canonical_json(def)?;
    let digest = Sha256::digest(json.as_bytes());
    Ok(hex::encode(digest))
}
