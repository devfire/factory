use super::transition::fits_byte_limit;
use crate::error::RunStoreError;
use crate::ports::NewArtifact;
use factory_dsl::{ChoiceCondition, ChoiceState};
use std::collections::BTreeSet;

/// Restores Choice-referenced leaf fields that were dropped because their
/// root value was offloaded (for example `structured_output: null` with the
/// full JSON in a pending artifact) or exceeded the transition byte limit.
/// Only the referenced leaves are carried, so a large sibling field does not
/// block the Choice. A referenced field that was offloaded but cannot be read,
/// or a non-null field whose projected value still exceeds the limit, is an
/// error rather than a silent miss; a plain `null` value is treated as absent.
pub(super) fn restore_choice_fields(
    choices: &[&ChoiceState],
    src: &serde_json::Map<String, serde_json::Value>,
    pending_artifacts: &[NewArtifact],
    out: &mut serde_json::Map<String, serde_json::Value>,
    max_bytes: usize,
) -> Result<(), RunStoreError> {
    let mut leaf_paths: Vec<Vec<&str>> = Vec::new();
    for choice in choices {
        for rule in &choice.choices {
            collect_condition_leaf_paths(&rule.condition, &mut leaf_paths);
        }
    }
    let mut roots = BTreeSet::new();
    for path in &leaf_paths {
        if let Some(root) = path.first() {
            roots.insert(*root);
        }
    }
    for root in roots {
        if matches!(root, "stdout" | "visit_index") || out.contains_key(root) {
            continue;
        }
        let full = if root == "structured_output" {
            structured_output_artifact_value(src, pending_artifacts)
                .or_else(|| src.get(root).filter(|v| !v.is_null()).cloned())
        } else {
            src.get(root).filter(|v| !v.is_null()).cloned()
        };
        let Some(full) = full else {
            if root == "structured_output" && has_offloaded_structured_output(src) {
                return Err(RunStoreError::InvalidTransition {
                    reason: format!("field `{root}` exceeds the {max_bytes} byte transition limit"),
                });
            }
            continue;
        };
        let mut projected = serde_json::Map::new();
        let mut whole_root = false;
        for path in leaf_paths.iter().filter(|p| p.first() == Some(&root)) {
            let Some((_, segments)) = path.split_first() else {
                continue;
            };
            if segments.is_empty() {
                whole_root = true;
                break;
            }
            if let Some(value) = get_nested_value(&full, segments) {
                insert_nested_value(&mut projected, segments, value.clone());
            }
        }
        let projected_value = if whole_root {
            full.clone()
        } else {
            serde_json::Value::Object(projected)
        };
        if projected_value
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
        {
            continue;
        }
        if fits_byte_limit(&projected_value, max_bytes) {
            out.insert(root.to_owned(), projected_value);
        } else {
            return Err(RunStoreError::InvalidTransition {
                reason: format!("field `{root}` exceeds the {max_bytes} byte transition limit"),
            });
        }
    }
    Ok(())
}

fn collect_condition_leaf_paths<'a>(condition: &'a ChoiceCondition, paths: &mut Vec<Vec<&'a str>>) {
    match condition {
        ChoiceCondition::And(items) | ChoiceCondition::Or(items) => {
            for item in items {
                collect_condition_leaf_paths(item, paths);
            }
        }
        ChoiceCondition::Not(inner) => collect_condition_leaf_paths(inner, paths),
        ChoiceCondition::StringEquals { variable, .. }
        | ChoiceCondition::NumericEquals { variable, .. }
        | ChoiceCondition::NumericLessThan { variable, .. }
        | ChoiceCondition::NumericGreaterThan { variable, .. }
        | ChoiceCondition::BooleanEquals { variable, .. }
        | ChoiceCondition::IsPresent { variable, .. } => {
            if let Some(rest) = variable.strip_prefix("$.") {
                let segments: Vec<&str> = rest.split('.').filter(|s| !s.is_empty()).collect();
                if !segments.is_empty() {
                    paths.push(segments);
                }
            }
        }
    }
}

#[must_use]
fn has_offloaded_structured_output(src: &serde_json::Map<String, serde_json::Value>) -> bool {
    src.get("structured_output_artifact")
        .is_some_and(|v| !v.is_null())
}

#[must_use]
fn structured_output_artifact_value(
    src: &serde_json::Map<String, serde_json::Value>,
    pending_artifacts: &[NewArtifact],
) -> Option<serde_json::Value> {
    let ref_id = src
        .get("structured_output_artifact")
        .and_then(|v| v.get("id"))
        .and_then(serde_json::Value::as_str)?;
    let artifact = pending_artifacts
        .iter()
        .find(|a| a.id().to_string() == ref_id)?;
    serde_json::from_slice(artifact.body()).ok()
}

#[must_use]
fn get_nested_value<'a>(
    value: &'a serde_json::Value,
    segments: &[&str],
) -> Option<&'a serde_json::Value> {
    let mut current = value;
    for segment in segments {
        current = current.get(*segment)?;
    }
    Some(current)
}

fn insert_nested_value(
    map: &mut serde_json::Map<String, serde_json::Value>,
    segments: &[&str],
    value: serde_json::Value,
) {
    let [head, tail @ ..] = segments else {
        return;
    };
    if tail.is_empty() {
        map.insert((*head).to_owned(), value);
        return;
    }
    let entry = map
        .entry((*head).to_owned())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if !entry.is_object() {
        *entry = serde_json::Value::Object(serde_json::Map::new());
    }
    if let serde_json::Value::Object(inner) = entry {
        insert_nested_value(inner, tail, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::RelativeArtifactPath;
    use factory_dsl::ChoiceRule;

    fn verdict_choice() -> ChoiceState {
        ChoiceState {
            choices: vec![ChoiceRule {
                condition: ChoiceCondition::StringEquals {
                    variable: "$.structured_output.verdict".to_owned(),
                    value: "approved".to_owned(),
                },
                next: "Approve".to_owned(),
            }],
            default: Some("Reject".to_owned()),
        }
    }

    #[test]
    fn structured_output_artifact_matches_by_id_not_filename_suffix() {
        let user_file = NewArtifact::new(
            RelativeArtifactPath::parse("review-structured-output.json").unwrap(),
            "application/json",
            br#"{"verdict":"wrong-user-file"}"#.to_vec(),
        )
        .unwrap();
        let offloaded = NewArtifact::new(
            RelativeArtifactPath::parse("logs/Review-task-structured-output.json").unwrap(),
            "application/json",
            br#"{"verdict":"approved","padding":"x"}"#.to_vec(),
        )
        .unwrap();

        let src: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "structured_output": null,
                "structured_output_artifact": {
                    "id": offloaded.id().to_string(),
                    "logical_path": "logs/Review-task-structured-output.json",
                },
            }))
            .unwrap();
        let mut out = serde_json::Map::new();
        let choice = verdict_choice();

        restore_choice_fields(
            &[&choice],
            &src,
            &[user_file, offloaded],
            &mut out,
            16 * 1024,
        )
        .unwrap();

        assert_eq!(
            out.get("structured_output")
                .and_then(|v| v.get("verdict"))
                .and_then(serde_json::Value::as_str),
            Some("approved")
        );
    }

    #[test]
    fn structured_output_artifact_ignores_suffix_without_ref_id() {
        let user_file = NewArtifact::new(
            RelativeArtifactPath::parse("review-structured-output.json").unwrap(),
            "application/json",
            br#"{"verdict":"approved"}"#.to_vec(),
        )
        .unwrap();
        let src = serde_json::Map::new();

        assert!(structured_output_artifact_value(&src, &[user_file]).is_none());
    }
}
