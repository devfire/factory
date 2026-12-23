use factory_dsl::{
    McpServerRef, McpServerStepConfig, OmpYoloAction, StateDef, TaskAction, canonical_json,
    canonical_sha256, parse_and_validate, parse_str, to_yaml, valid_mcp_tool_name,
    validate_mcp_server_name,
};

fn workflow(mcp: &str, network: &str) -> String {
    format!(
        r#"
version: "1"
name: mcp-test
default_max_output_bytes: 1048576
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: omp_yolo
      model: "anthropic/claude-sonnet-4-5"
      prompt: "plan"
      network: {network}
{mcp}
    end: true
"#
    )
}

fn servers(yaml: &str) -> Vec<McpServerRef> {
    let def = match parse_and_validate(yaml) {
        Ok(def) => def,
        Err(err) => panic!("valid workflow: {err}"),
    };
    let Some(StateDef::Task(task)) = def.states.get("Plan") else {
        panic!("task")
    };
    let TaskAction::OmpYolo(OmpYoloAction { mcp_servers, .. }) = &task.action else {
        panic!("omp_yolo")
    };
    mcp_servers.clone()
}

#[test]
fn shorthand_and_detailed_parse_and_round_trip() {
    let yaml = workflow(
        "      mcp_servers: [\"github\", {name: linear, allowed_tools: [get_issue]}]",
        "enabled",
    );
    let got = servers(&yaml);
    assert_eq!(
        got,
        vec![
            McpServerRef::Name("github".to_owned()),
            McpServerRef::Detailed(McpServerStepConfig {
                name: "linear".to_owned(),
                allowed_tools: Some(vec!["get_issue".to_owned()]),
            }),
        ]
    );
    // Round-trip through canonical JSON preserves both forms.
    let def = parse_and_validate(&yaml).unwrap();
    let json = canonical_json(&def).unwrap();
    assert!(
        json.contains(
            "\"mcp_servers\":[\"github\",{\"allowed_tools\":[\"get_issue\"],\"name\":\"linear\"}]"
        ),
        "{json}"
    );
    let reparsed = parse_and_validate(&to_yaml(&def).unwrap()).unwrap();
    assert_eq!(canonical_json(&reparsed).unwrap(), json);
    // Detailed without allowed_tools omits the key.
    let yaml2 = workflow("      mcp_servers: [{name: github}]", "enabled");
    assert_eq!(
        servers(&yaml2),
        vec![McpServerRef::Detailed(McpServerStepConfig {
            name: "github".to_owned(),
            allowed_tools: None
        })]
    );
    assert!(
        !canonical_json(&parse_and_validate(&yaml2).unwrap())
            .unwrap()
            .contains("allowed_tools")
    );
}

#[test]
fn canonical_hash_unchanged_without_mcp_servers() {
    let yaml = workflow("", "enabled");
    let def = parse_and_validate(&yaml).unwrap();
    let json = canonical_json(&def).unwrap();
    assert!(!json.contains("mcp_servers"), "{json}");
    // Explicit empty list parses to empty and hashes identically.
    let empty = workflow("      mcp_servers: []", "enabled");
    assert_eq!(
        canonical_sha256(&parse_and_validate(&empty).unwrap()).unwrap(),
        canonical_sha256(&def).unwrap()
    );
    // Walking skeleton golden hash is untouched.
    let skeleton = include_str!("../../../examples/walking-skeleton.yaml");
    assert_eq!(
        canonical_sha256(&parse_and_validate(skeleton).unwrap()).unwrap(),
        "ffdf28c205a3da219cade5311d5a0349b126b651e468a97c9f849f16bd8a51a4"
    );
}

#[test]
fn detailed_rejects_unknown_and_duplicate_fields() {
    for bad in [
        "      mcp_servers: [{name: github, command: ls}]",
        "      mcp_servers: [{name: github, name: linear}]",
        "      mcp_servers: [{name: github, allowed_tools: [a], allowed_tools: [b]}]",
        "      mcp_servers: [{allowed_tools: [a]}]",
    ] {
        assert!(
            parse_str(&workflow(bad, "enabled")).is_err(),
            "must reject: {bad}"
        );
    }
}

#[test]
fn validation_rejects_bad_mcp_servers() {
    let cases: Vec<(String, &str)> = vec![
        (
            workflow("      mcp_servers: [github, github]", "enabled"),
            "duplicate",
        ),
        (
            workflow(
                "      mcp_servers: [{name: github, allowed_tools: []}]",
                "enabled",
            ),
            "must not be empty",
        ),
        (
            workflow(
                "      mcp_servers: [{name: github, allowed_tools: [a, a]}]",
                "enabled",
            ),
            "duplicate",
        ),
        (
            workflow("      mcp_servers: [\"../foo\"]", "enabled"),
            "not a valid",
        ),
        (
            workflow("      mcp_servers: [\"-bad\"]", "enabled"),
            "not a valid",
        ),
        (
            workflow("      mcp_servers: [\"has space\"]", "enabled"),
            "not a valid",
        ),
        (
            workflow(
                "      mcp_servers: [{name: github, allowed_tools: [\"bad tool\"]}]",
                "enabled",
            ),
            "not a valid",
        ),
        (
            workflow("      mcp_servers: [github]", "disabled"),
            "network",
        ),
    ];
    for (yaml, needle) in cases {
        let err = parse_and_validate(&yaml).unwrap_err();
        assert!(
            err.to_string().contains(needle),
            "expected {needle:?} in {err}"
        );
    }
    // >16 servers
    let many = (0..17)
        .map(|i| format!("s{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let err = parse_and_validate(&workflow(
        &format!("      mcp_servers: [{many}]"),
        "enabled",
    ))
    .unwrap_err();
    assert!(err.to_string().contains("maximum 16"), "{err}");
    // >128 tools
    let tools = (0..129)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let err = parse_and_validate(&workflow(
        &format!("      mcp_servers: [{{name: github, allowed_tools: [{tools}]}}]"),
        "enabled",
    ))
    .unwrap_err();
    assert!(err.to_string().contains("maximum 128"), "{err}");
}

#[test]
fn name_and_tool_validators() {
    assert!(validate_mcp_server_name("github"));
    assert!(validate_mcp_server_name("a.b-c_d9"));
    assert!(!validate_mcp_server_name(""));
    assert!(!validate_mcp_server_name("."));
    assert!(!validate_mcp_server_name(".."));
    assert!(!validate_mcp_server_name("-x"));
    assert!(!validate_mcp_server_name(&"a".repeat(65)));
    assert!(valid_mcp_tool_name("get_issue"));
    assert!(valid_mcp_tool_name(&"t".repeat(128)));
    assert!(!valid_mcp_tool_name(""));
    assert!(!valid_mcp_tool_name(&"t".repeat(129)));
    assert!(!valid_mcp_tool_name("bad tool"));
    assert!(!valid_mcp_tool_name("bad\ttool"));
    assert!(!valid_mcp_tool_name("café"));
}
