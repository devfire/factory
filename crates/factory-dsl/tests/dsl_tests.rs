use factory_dsl::{
    DslError, MAX_WORKFLOW_YAML_BYTES, StateDef, canonical_json, canonical_sha256,
    default_walking_skeleton_yaml, eval_choice, parse_and_validate, parse_and_validate_reader,
    parse_str,
};
use serde_json::json;

#[test]
fn default_walking_skeleton_parses_validates_and_snapshots() {
    let def = parse_and_validate(default_walking_skeleton_yaml()).unwrap();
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
