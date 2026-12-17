use factory_dsl::{
    DslError, MAX_WORKFLOW_YAML_BYTES, StateDef, canonical_json, canonical_sha256, eval_choice,
    parse_and_validate, parse_and_validate_reader, parse_str,
};
use serde_json::json;
use std::fmt::Write as _;

const WALKING_SKELETON_YAML: &str = include_str!("../../../examples/walking-skeleton.yaml");

#[test]
fn default_walking_skeleton_parses_validates_and_snapshots() {
    let def = parse_and_validate(WALKING_SKELETON_YAML).unwrap();
    assert_eq!(def.name, "walking-skeleton");
    assert_eq!(def.start_at, "DraftPlan");
    assert_eq!(def.states.len(), 5);

    let canonical = canonical_json(&def).unwrap();
    let hash = canonical_sha256(&def).unwrap();
    assert_eq!(hash.len(), 64);

    insta::assert_json_snapshot!("walking_skeleton_ast", def);
    insta::assert_snapshot!("walking_skeleton_sha256", hash);
    assert!(canonical.contains("\"start_at\":\"DraftPlan\""));
}

#[test]
fn byte_cap_rejects_oversized_string_and_reader() {
    let oversized = "a".repeat(MAX_WORKFLOW_YAML_BYTES + 1);
    assert!(matches!(
        parse_str(&oversized),
        Err(DslError::InputTooLarge { max_bytes }) if max_bytes == MAX_WORKFLOW_YAML_BYTES
    ));

    let reader_err = parse_and_validate_reader(oversized.as_bytes());
    assert!(matches!(
        reader_err,
        Err(DslError::InputTooLarge { max_bytes }) if max_bytes == MAX_WORKFLOW_YAML_BYTES
    ));
}

#[test]
fn rejects_unknown_fields_and_invalid_graphs() {
    let unknown_field = r#"
version: "1"
name: bad
start_at: Done
extra_top_level: true
states:
  Done:
    type: succeed
"#;
    assert!(matches!(parse_str(unknown_field), Err(DslError::YamlParse(_))));

    let unreachable_and_no_terminal = r#"
version: "1"
name: loop-only
start_at: A
states:
  A:
    type: pass
    next: B
  B:
    type: pass
    next: A
  Orphan:
    type: succeed
"#;
    let err = parse_and_validate(unreachable_and_no_terminal).unwrap_err();
    insta::assert_snapshot!("invalid_graph_error", err.to_string());
}

#[test]
fn rejects_omp_yolo_without_model() {
    let missing_model = r#"
version: "1"
name: no-model
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: omp_yolo
      prompt: "plan"
    end: true
"#;
    let err = parse_and_validate(missing_model).unwrap_err();
    assert!(
        err.to_string().contains("model"),
        "missing model must abort parsing: {err}"
    );

    let empty_model = missing_model.replace("prompt: \"plan\"", "model: \"  \"\n      prompt: \"plan\"");
    let err = parse_and_validate(&empty_model).unwrap_err();
    assert!(
        err.to_string().contains("omp_yolo.model must not be empty"),
        "empty model must abort validation: {err}"
    );
}

#[test]
fn rejects_path_traversal_in_artifact_refs() {
    let bad_artifact = r#"
version: "1"
name: bad-artifact
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: omp_yolo
      model: "anthropic/claude-sonnet-4-5"
      prompt: "plan"
      outputs:
        - "../escape.md"
    end: true
"#;
    let err = parse_and_validate(bad_artifact).unwrap_err();
    assert!(err.to_string().contains("invalid relative artifact path"));
}

#[test]
fn evaluates_choice_state_and_default_branch() {
    let yaml = r#"
version: "1"
name: choice-demo
start_at: Route
states:
  Route:
    type: choice
    choices:
      - condition:
          and:
            - numeric_equals:
                variable: $.exit_code
                value: 0
            - boolean_equals:
                variable: $.passed
                value: true
        next: Done
      - condition:
          numeric_less_than:
            variable: $.visit_index
            value: 3
        next: RetryPass
    default: Failed
  RetryPass:
    type: pass
    result:
      retried: true
    next: Done
  Done:
    type: succeed
  Failed:
    type: fail
    error_code: CheckFailed
    cause: "all checks failed"
"#;
    let def = parse_and_validate(yaml).unwrap();
    let StateDef::Choice(choice) = def.states.get("Route").unwrap() else {
        panic!("expected choice state");
    };

    assert_eq!(
        eval_choice("Route", choice, &json!({ "exit_code": 0, "passed": true })).unwrap(),
        "Done"
    );
    assert_eq!(
        eval_choice("Route", choice, &json!({ "exit_code": 1, "visit_index": 2 })).unwrap(),
        "RetryPass"
    );
    assert_eq!(
        eval_choice("Route", choice, &json!({ "exit_code": 1, "visit_index": 5 })).unwrap(),
        "Failed"
    );
}

#[test]
fn rejects_duplicate_state_keys() {
    let dup_states = r#"
version: "1"
name: dup-states
start_at: Done
states:
  Done:
    type: pass
    next: Done
  Done:
    type: succeed
"#;
    let err = parse_str(dup_states).unwrap_err();
    assert!(
        matches!(err, DslError::YamlParse(_)),
        "expected YamlParse for duplicate state keys, got: {err}"
    );
}

#[test]
fn enforces_strict_yaml_1_2_booleans() {
    let yaml_1_1_bool = r#"
version: "1"
name: strict-bool
start_at: Plan
states:
  Plan:
    type: pass
    end: yes
"#;
    let err = parse_str(yaml_1_1_bool).unwrap_err();
    assert!(
        matches!(err, DslError::YamlParse(_)),
        "expected YamlParse for YAML 1.1 boolean `yes`, got: {err}"
    );
}

#[test]
fn enforces_parser_budget_against_nesting_and_alias_bombs() {
    // Deeply nested choice condition exceeding max_depth (32) well under 64 KiB.
    let mut deeply_nested = String::from(
        "version: \"1\"\nname: deep\nstart_at: R\nstates:\n  Done:\n    type: succeed\n  R:\n    type: choice\n    default: Done\n    choices:\n      - next: Done\n        condition:\n",
    );
    for depth in 0..40 {
        let indent = "  ".repeat(depth + 5);
        writeln!(deeply_nested, "{indent}not:").unwrap();
    }
    let leaf_indent = "  ".repeat(45);
    write!(
        deeply_nested,
        "{leaf_indent}boolean_equals:\n{leaf_indent}  variable: $.ok\n{leaf_indent}  value: true\n"
    )
    .unwrap();
    assert!(deeply_nested.len() < MAX_WORKFLOW_YAML_BYTES);
    let err = parse_str(&deeply_nested).unwrap_err();
    assert!(
        matches!(err, DslError::YamlParse(_)),
        "expected YamlParse for excessive nesting depth, got: {err}"
    );

    // Multi-document stream exceeding max_documents (1).
    let multi_doc = "version: \"1\"\nname: a\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n---\nversion: \"1\"\nname: b\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let err = parse_str(multi_doc).unwrap_err();
    assert!(
        matches!(err, DslError::YamlParse(_)),
        "expected YamlParse for multi-document YAML, got: {err}"
    );
}
