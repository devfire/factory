use factory_dsl::{
    DslError, MAX_WORKFLOW_YAML_BYTES, PassState, StateDef, WorkflowDef, canonical_sha256,
    parse_and_validate, to_yaml,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const WALKING_SKELETON_YAML: &str = include_str!("../../../examples/walking-skeleton.yaml");
const PLAN_REVIEW_LOOP_YAML: &str = include_str!("../../../examples/plan-review-loop.yaml");

#[test]
fn walking_skeleton_round_trips_with_identical_hash_and_compact_yaml() {
    let original = parse_and_validate(WALKING_SKELETON_YAML).unwrap();
    let original_hash = canonical_sha256(&original).unwrap();

    let rendered = to_yaml(&original).unwrap();
    assert!(
        !rendered.contains(": null"),
        "unexpected null in:\n{rendered}"
    );
    assert!(
        !rendered.contains(": []"),
        "unexpected empty list in:\n{rendered}"
    );
    assert!(
        !rendered.contains("end: false"),
        "unexpected end: false in:\n{rendered}"
    );

    let reparsed = parse_and_validate(&rendered).unwrap();
    assert_eq!(reparsed, original);
    assert_eq!(canonical_sha256(&reparsed).unwrap(), original_hash);

    insta::assert_snapshot!("walking_skeleton_compact_yaml", rendered);
}

#[test]
fn plan_review_loop_round_trips_with_identical_hash_and_compact_yaml() {
    let original = parse_and_validate(PLAN_REVIEW_LOOP_YAML).unwrap();
    let original_hash = canonical_sha256(&original).unwrap();

    let rendered = to_yaml(&original).unwrap();
    assert!(
        !rendered.contains(": null"),
        "unexpected null in:\n{rendered}"
    );
    assert!(
        !rendered.contains(": []"),
        "unexpected empty list in:\n{rendered}"
    );
    assert!(
        !rendered.contains("end: false"),
        "unexpected end: false in:\n{rendered}"
    );

    let reparsed = parse_and_validate(&rendered).unwrap();
    assert_eq!(reparsed, original);
    assert_eq!(canonical_sha256(&reparsed).unwrap(), original_hash);

    insta::assert_snapshot!("plan_review_loop_compact_yaml", rendered);
}

#[test]
fn preserves_non_default_values_and_pass_result_payload() {
    let yaml = r#"
version: "1"
name: non-default
default_max_output_bytes: 1048576
start_at: RunCmd
states:
  RunCmd:
    type: task
    action:
      kind: command
      argv: ["echo", "hi"]
      network: enabled
    retry:
      - error_equals: ["transient"]
        max_attempts: 5
        initial_interval_secs: 5
        max_interval_secs: 60
        backoff_rate: 2.0
    next: Wait
  Wait:
    type: wait_for_approval
    prompt: "ok?"
    plan_artifact: "custom.md"
    timeout_secs: 3600
    on_approve: Inject
    on_reject: Done
  Inject:
    type: pass
    result:
      next: null
      end: false
    next: Done
  Done:
    type: succeed
"#;
    let original = parse_and_validate(yaml).unwrap();
    let rendered = to_yaml(&original).unwrap();
    assert!(rendered.contains("network: enabled"));
    assert!(rendered.contains("max_attempts: 5"));
    assert!(!rendered.contains("initial_interval_secs"));
    assert!(!rendered.contains("backoff_rate"));
    assert!(rendered.contains("plan_artifact: custom.md"));
    assert!(rendered.contains("timeout_secs: 3600"));

    let reparsed = parse_and_validate(&rendered).unwrap();
    assert_eq!(reparsed, original);
    assert_eq!(
        canonical_sha256(&reparsed).unwrap(),
        canonical_sha256(&original).unwrap()
    );
    let StateDef::Pass(PassState { result, .. }) = reparsed.states.get("Inject").unwrap() else {
        panic!("expected pass state");
    };
    assert_eq!(
        result.as_ref(),
        Some(&json!({ "next": null, "end": false }))
    );
}

#[test]
fn to_yaml_enforces_max_size_cap() {
    let mut states = BTreeMap::new();
    states.insert(
        "Huge".to_owned(),
        StateDef::Pass(PassState {
            result: Some(Value::String("x".repeat(MAX_WORKFLOW_YAML_BYTES + 128))),
            next: None,
            end: true,
        }),
    );
    let def = WorkflowDef {
        version: "1".to_owned(),
        name: "huge".to_owned(),
        start_at: "Huge".to_owned(),
        default_max_output_bytes: None,
        states,
    };
    assert!(matches!(
        to_yaml(&def),
        Err(DslError::InputTooLarge { max_bytes }) if max_bytes == MAX_WORKFLOW_YAML_BYTES
    ));
}
