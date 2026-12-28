use crate::ast::{
    DEFAULT_APPROVAL_TIMEOUT_SECS, DEFAULT_PLAN_ARTIFACT, DEFAULT_RETRY_BACKOFF_RATE,
    DEFAULT_RETRY_INITIAL_SECS, DEFAULT_RETRY_MAX_ATTEMPTS, DEFAULT_RETRY_MAX_SECS, WorkflowDef,
};
use crate::error::{DslError, JsonError};
use crate::parser::MAX_WORKFLOW_YAML_BYTES;
use serde_json::{Map, Value};

/// Serializes a [`WorkflowDef`] into compact, human-readable YAML.
///
/// Redundant defaults and `null` optional fields are pruned from a temporary
/// `serde_json::Value` copy so `ast.rs` serde attributes (and therefore all
/// existing [`crate::canonical_sha256`] digests) remain byte-for-byte unchanged.
///
/// Comments and custom key ordering are **not** preserved when regenerating
/// YAML from the AST.
///
/// # Errors
///
/// Returns [`DslError::CanonicalSerialize`] if converting `def` to JSON fails,
/// [`DslError::YamlSerialize`] if YAML emission fails, or
/// [`DslError::InputTooLarge`] if the output exceeds [`MAX_WORKFLOW_YAML_BYTES`].
pub fn to_yaml(def: &WorkflowDef) -> Result<String, DslError> {
    let mut value = serde_json::to_value(def)
        .map_err(|err| DslError::CanonicalSerialize(JsonError::new(err)))?;
    prune_workflow(&mut value);
    let yaml =
        serde_saphyr::to_string(&value).map_err(|err| DslError::YamlSerialize(err.to_string()))?;
    if yaml.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(DslError::InputTooLarge {
            max_bytes: MAX_WORKFLOW_YAML_BYTES,
        });
    }
    Ok(yaml)
}

fn prune_workflow(value: &mut Value) {
    let Some(root) = value.as_object_mut() else {
        return;
    };
    let Some(states) = root.get_mut("states").and_then(Value::as_object_mut) else {
        return;
    };
    for state in states.values_mut() {
        prune_state(state);
    }
}

fn prune_state(value: &mut Value) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    let state_type = obj.get("type").and_then(Value::as_str).map(str::to_owned);
    match state_type.as_deref() {
        Some("task") => prune_task_state(obj),
        Some("wait_for_approval") => prune_wait_state(obj),
        Some("choice") => remove_if_null(obj, "default"),
        Some("pass") => {
            remove_if_null(obj, "result");
            remove_if_null(obj, "next");
            remove_if_false(obj, "end");
        }
        Some(_) | None => {}
    }
}

fn prune_task_state(obj: &mut Map<String, Value>) {
    remove_if_null(obj, "idempotency");
    remove_if_null(obj, "next");
    remove_if_false(obj, "end");
    if let Some(action) = obj.get_mut("action").and_then(Value::as_object_mut) {
        prune_task_action(action);
    }
    if let Some(retries) = obj.get_mut("retry").and_then(Value::as_array_mut) {
        for rule in retries.iter_mut() {
            if let Some(rule_obj) = rule.as_object_mut() {
                prune_retry_rule(rule_obj);
            }
        }
    }
    remove_if_empty_array(obj, "retry");
    remove_if_empty_array(obj, "catch");
}

fn prune_task_action(obj: &mut Map<String, Value>) {
    let kind = obj.get("kind").and_then(Value::as_str).map(str::to_owned);
    remove_if_str(obj, "workspace", "read_only");
    match kind.as_deref() {
        Some("omp_yolo") => {
            remove_if_empty_array(obj, "mcp_servers");
            remove_if_null(obj, "output_schema");
            remove_if_str(obj, "network", "enabled");
            remove_if_empty_array(obj, "inputs");
            remove_if_empty_array(obj, "outputs");
            remove_if_false(obj, "require_approval_binding");
            remove_if_false(obj, "publish_revision");
            remove_if_false(obj, "include_workflow_snapshot");
        }
        Some("command") => {
            remove_if_empty_array(obj, "argv");
            remove_if_str(obj, "network", "disabled");
            remove_if_empty_array(obj, "inputs");
            remove_if_empty_array(obj, "outputs");
            remove_if_false(obj, "publish_revision");
        }
        Some("git_publish") => {
            remove_if_str(obj, "network", "enabled");
        }
        Some(_) | None => {}
    }
}

fn prune_retry_rule(obj: &mut Map<String, Value>) {
    if obj.get("max_attempts").and_then(Value::as_u64)
        == Some(u64::from(DEFAULT_RETRY_MAX_ATTEMPTS))
    {
        obj.remove("max_attempts");
    }
    if obj.get("initial_interval_secs").and_then(Value::as_u64) == Some(DEFAULT_RETRY_INITIAL_SECS)
    {
        obj.remove("initial_interval_secs");
    }
    if obj.get("max_interval_secs").and_then(Value::as_u64) == Some(DEFAULT_RETRY_MAX_SECS) {
        obj.remove("max_interval_secs");
    }
    if obj.get("backoff_rate").and_then(Value::as_f64) == Some(DEFAULT_RETRY_BACKOFF_RATE) {
        obj.remove("backoff_rate");
    }
}

fn prune_wait_state(obj: &mut Map<String, Value>) {
    remove_if_str(obj, "plan_artifact", DEFAULT_PLAN_ARTIFACT);
    if obj.get("timeout_secs").and_then(Value::as_u64) == Some(DEFAULT_APPROVAL_TIMEOUT_SECS) {
        obj.remove("timeout_secs");
    }
}

fn remove_if_null(obj: &mut Map<String, Value>, key: &str) {
    if matches!(obj.get(key), Some(Value::Null)) {
        obj.remove(key);
    }
}

fn remove_if_false(obj: &mut Map<String, Value>, key: &str) {
    if matches!(obj.get(key), Some(Value::Bool(false))) {
        obj.remove(key);
    }
}

fn remove_if_empty_array(obj: &mut Map<String, Value>, key: &str) {
    if obj
        .get(key)
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        obj.remove(key);
    }
}

fn remove_if_str(obj: &mut Map<String, Value>, key: &str, expected: &str) {
    if obj.get(key).and_then(Value::as_str) == Some(expected) {
        obj.remove(key);
    }
}
