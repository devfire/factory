use factory_dsl::{
    McpServerRef, McpServerStepConfig, OmpYoloAction, StateDef, TaskAction, canonical_json,
    parse_and_validate, parse_str, to_yaml,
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
