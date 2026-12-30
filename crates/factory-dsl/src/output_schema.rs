//! Validation of `omp_yolo.output_schema`.
//!
//! The value is passed to `omp` as `--output-schema=<value>`, and `omp`
//! refuses a malformed schema (exit code 2) before any model call, so a
//! schema that only fails here bills nothing but fails every attempt.
//! Validation therefore requires a JSON object with a valid `type`
//! (paths are not supported: a non-JSON value is rejected, never read).

/// JSON Schema `type` values accepted at the schema root.
const VALID_TYPES: &[&str] = &[
    "array", "boolean", "integer", "null", "number", "object", "string",
];

/// Appends an issue when `schema` is not a JSON object with a valid
/// `type` (a single type name or a non-empty list of type names).
pub(crate) fn validate_output_schema(state_name: &str, schema: &str, issues: &mut Vec<String>) {
    let valid = serde_json::from_str::<serde_json::Value>(schema)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .and_then(|object| object.get("type").cloned())
        .is_some_and(|type_value| match &type_value {
            serde_json::Value::String(name) => VALID_TYPES.contains(&name.as_str()),
            serde_json::Value::Array(names) => {
                !names.is_empty()
                    && names
                        .iter()
                        .all(|name| name.as_str().is_some_and(|s| VALID_TYPES.contains(&s)))
            }
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::Object(_) => false,
        });
    if !valid {
        issues.push(format!(
            "state `{state_name}`: `omp_yolo.output_schema` must be a JSON object with a \
             valid `type` (one of {})",
            VALID_TYPES.join(", ")
        ));
    }
}
