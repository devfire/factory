use factory_dsl::{
    ChoiceCondition, DslError, MAX_WORKFLOW_YAML_BYTES, StateDef, TaskAction, canonical_json,
    canonical_sha256, eval_choice, eval_condition, parse_and_validate, parse_and_validate_existing,
    parse_and_validate_reader, parse_str,
};

#[test]
fn bundled_plan_review_implement_example_opens_a_pull_request() {
    // The README's main workflow ends in a pull request; that only happens
    // when Publish sets change_request_base/title/body (all three together).
    let yaml = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/plan-review-implement.yaml"),
    )
    .expect("read examples/plan-review-implement.yaml");
    let workflow = parse_str(&yaml).expect("example workflow parses and validates");
    let StateDef::Task(publish) = workflow
        .states
        .get("Publish")
        .expect("example has a Publish state")
    else {
        panic!("Publish must be a task state");
    };
    let TaskAction::GitPublish(action) = &publish.action else {
        panic!("Publish must be a git_publish task");
    };
    assert_eq!(
        action.change_request_base.as_deref(),
        Some("main"),
        "Publish must name a base branch so a pull request is opened"
    );
    assert!(
        action
            .change_request_title
            .as_ref()
            .is_some_and(|title| !title.trim().is_empty()),
        "Publish must set a change-request title"
    );
    assert!(
        action
            .change_request_body
            .as_ref()
            .is_some_and(|body| !body.trim().is_empty()),
        "Publish must set a change-request body"
    );
}
use serde_json::json;
use std::fmt::Write as _;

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
fn rejects_unknown_fields_inside_every_action_kind() {
    for action in [
        "kind: omp_yolo\n      prompt: p\n      model: anthropic/claude-sonnet-4",
        "kind: command",
        "kind: git_publish",
    ] {
        let yaml = format!(
            "version: \"1\"\nname: bad\nstart_at: T\nstates:\n  T:\n    type: task\n    action:\n      {action}\n    end: true\n"
        );
        assert!(parse_str(&yaml).is_ok(), "{action}");
        let typo = yaml.replace(
            "    end: true",
            "      publish_revison: true\n    end: true",
        );
        assert!(
            matches!(parse_str(&typo), Err(DslError::YamlParse(_))),
            "{action}"
        );
    }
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
    assert!(matches!(
        parse_str(unknown_field),
        Err(DslError::YamlParse(_))
    ));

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
default_max_output_bytes: 1048576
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

    let empty_model =
        missing_model.replace("prompt: \"plan\"", "model: \"  \"\n      prompt: \"plan\"");
    let err = parse_and_validate(&empty_model).unwrap_err();
    assert!(
        err.to_string().contains("omp_yolo.model") && err.to_string().contains("must be non-empty"),
        "empty model must abort validation: {err}"
    );
}

#[test]
fn omp_yolo_model_must_name_an_explicit_provider() {
    let with_model = |model: &str| {
        format!(
            r#"
version: "1"
name: explicit-provider
default_max_output_bytes: 1048576
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: omp_yolo
      model: "{model}"
      prompt: "plan"
    end: true
"#
        )
    };
    // Fuzzy vendor prefixes, bare ids, and empty remainders name no
    // provider: they would bill whichever connection is bound at dispatch.
    for model in [
        "meta/muse-ember-1.1",
        "deepseek/deepseek-v4.1-flash-1214",
        "claude-sonnet-4-5",
        "anthropic/",
        "openrouter/",
    ] {
        let err = parse_and_validate(&with_model(model)).unwrap_err();
        assert!(
            err.to_string().contains("must name an explicit provider"),
            "model {model:?} must be rejected: {err}"
        );
    }
    // Every explicit provider kind validates, including the gemini alias
    // and OpenRouter's slash-carrying vendor/model ids.
    for model in [
        "anthropic/claude-sonnet-4-5",
        "openai/gpt-5",
        "openrouter/meta/muse-ember-1.1",
        "openrouter/deepseek/deepseek-v4.1-flash-1214",
        "google/gemini-2.5-flash",
        "gemini/gemini-2.5-flash",
        "bedrock/amazon.nova-pro-v1:0",
    ] {
        assert!(
            parse_and_validate(&with_model(model)).is_ok(),
            "model {model:?} must validate"
        );
    }
}

#[test]
fn omp_skills_parse_validate_and_reject_bad_refs() {
    let with_skills = |skills: &str| {
        format!(
            r#"
version: "1"
name: skilled
default_max_output_bytes: 1048576
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: omp_yolo
      model: "anthropic/claude-sonnet-4-5"
      prompt: "plan"
      skills: {skills}
    end: true
"#
        )
    };
    // Explicit list and explicit opt-out both validate.
    let def = parse_and_validate(&with_skills(
        r#"["rust-testing", "rust-defensive-programming"]"#,
    ))
    .unwrap();
    let factory_dsl::StateDef::Task(task) = &def.states["Plan"] else {
        panic!("Plan must be a task");
    };
    let factory_dsl::TaskAction::OmpYolo(factory_dsl::OmpYoloAction { skills, .. }) = &task.action
    else {
        panic!("Plan must be omp_yolo");
    };
    assert_eq!(
        skills.as_deref(),
        Some(
            [
                "rust-testing".to_owned(),
                "rust-defensive-programming".to_owned()
            ]
            .as_slice()
        )
    );
    assert!(parse_and_validate(&with_skills("[]")).is_ok());

    // Omitted skills stay `None` (mount-all semantics + stable hash).
    let omitted = with_skills("[]").replace("      skills: []\n", "");
    let def = parse_and_validate(&omitted).unwrap();
    let factory_dsl::StateDef::Task(task) = &def.states["Plan"] else {
        panic!("Plan must be a task");
    };
    let factory_dsl::TaskAction::OmpYolo(factory_dsl::OmpYoloAction { skills, .. }) = &task.action
    else {
        panic!("Plan must be omp_yolo");
    };
    assert_eq!(skills, &None);

    // Duplicates, path-escaping names, and overlong lists are rejected.
    let err = parse_and_validate(&with_skills(
        r#"["rust-defensive-programming", "rust-defensive-programming"]"#,
    ))
    .unwrap_err();
    assert!(err.to_string().contains("duplicate"), "{err}");
    let err = parse_and_validate(&with_skills(r#"["../etc"]"#)).unwrap_err();
    assert!(err.to_string().contains("not a valid"), "{err}");
    let many = (0..65)
        .map(|i| format!("\"s{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let err = parse_and_validate(&with_skills(&format!("[{many}]"))).unwrap_err();
    assert!(err.to_string().contains("maximum 64"), "{err}");
}

#[test]
fn llm_provider_ref_must_be_well_formed_and_match_model_provider() {
    let pinned = |model: &str, pin: &str| {
        format!(
            r#"
version: "1"
name: pinned
default_max_output_bytes: 1048576
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: omp_yolo
      model: "{model}"
      llm_provider_ref: "{pin}"
      prompt: "plan"
    end: true
"#
        )
    };
    // Matching kind pins cleanly.
    assert!(
        parse_and_validate(&pinned(
            "bedrock/amazon.nova-pro-v1:0",
            "bedrock-0123456789ab"
        ))
        .is_ok()
    );
    // Pinning a different kind than the model's provider is rejected.
    let err = parse_and_validate(&pinned(
        "bedrock/amazon.nova-pro-v1:0",
        "openrouter-0123456789ab",
    ))
    .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    // Malformed refs are rejected.
    let err =
        parse_and_validate(&pinned("bedrock/amazon.nova-pro-v1:0", "bedrock-XYZ")).unwrap_err();
    assert!(err.to_string().contains("must look like"), "{err}");
}

#[test]
fn rejects_path_traversal_in_artifact_refs() {
    let bad_artifact = r#"
version: "1"
name: bad-artifact
default_max_output_bytes: 1048576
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

    let bad_catch_artifact = r#"
version: "1"
name: bad-catch-artifact
default_max_output_bytes: 1048576
start_at: Verify
states:
  Verify:
    type: task
    action:
      kind: command
      argv: ["true"]
    catch:
      - error_equals: ["VerificationFailed"]
        failure_artifact: "../escape.json"
        next: Done
    end: true
  Done:
    type: succeed
"#;
    let err = parse_and_validate(bad_catch_artifact).unwrap_err();
    assert!(err.to_string().contains("catch[0].failure_artifact"));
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
        eval_choice(
            "Route",
            choice,
            &json!({ "exit_code": 1, "visit_index": 2 })
        )
        .unwrap(),
        "RetryPass"
    );
    assert_eq!(
        eval_choice(
            "Route",
            choice,
            &json!({ "exit_code": 1, "visit_index": 5 })
        )
        .unwrap(),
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

#[test]
fn rejects_trap_cycle_and_overlong_state_names() {
    let trap = r#"
version: "1"
name: trap
start_at: A
states:
  A:
    type: pass
    next: B
  B:
    type: pass
    next: A
  Done:
    type: succeed
"#;
    let err = parse_and_validate(trap).unwrap_err();
    assert!(err.to_string().contains("trapped in a cycle"), "{err}");
    assert!(err.to_string().contains("unreachable"), "{err}");

    let long_name = "a".repeat(65);
    let yaml = format!(
        "version: \"1\"\nname: long\nstart_at: {long_name}\nstates:\n  {long_name}:\n    type: succeed\n"
    );
    let err = parse_and_validate(&yaml).unwrap_err();
    assert!(err.to_string().contains("1..=64"), "{err}");
}

#[test]
fn numeric_equals_is_exact_for_integers_and_relative_for_floats() {
    let ctx = json!({ "n": 9_007_199_254_740_993_i64, "f": 0.0 });
    let cond = ChoiceCondition::NumericEquals {
        variable: "$.n".to_owned(),
        value: 9_007_199_254_740_992.0,
    };
    assert!(!eval_condition("S", &cond, &ctx, 1).unwrap());
    let cond = ChoiceCondition::NumericEquals {
        variable: "$.f".to_owned(),
        value: 1e-17,
    };
    assert!(!eval_condition("S", &cond, &ctx, 1).unwrap());
}

#[test]
fn canonical_json_normalizes_negative_zero() {
    let yaml = r#"
version: "1"
name: neg-zero
start_at: Route
states:
  Route:
    type: choice
    default: Done
    choices:
      - condition:
          numeric_equals:
            variable: $.x
            value: -0.0
        next: Done
  Done:
    type: succeed
"#;
    let def = parse_and_validate(yaml).unwrap();
    assert!(!canonical_json(&def).unwrap().contains("-0.0"));
}

#[test]
fn git_publish_rejects_workspace_field() {
    let yaml = "version: \"1\"\nname: pub\nstart_at: Pub\nstates:\n  Pub:\n    type: task\n    action:\n      kind: git_publish\n      workspace: read_only\n    end: true\n";
    assert!(
        matches!(parse_str(yaml), Err(DslError::YamlParse(_))),
        "git_publish.workspace must be rejected, not silently ignored"
    );
}

#[test]
fn git_publish_branch_validation_rejects_invalid_git_refs() {
    for bad in [
        "a//b",
        "main/",
        "/main",
        ".hidden",
        "foo/.bar",
        "main.lock",
        "foo.lock/bar",
        "foo@{0}",
        "@",
        "main.",
        "feat~1",
        "feat^2",
        "a:b",
        "a?b",
        "a*b",
        "a[b",
        r"a\b",
    ] {
        let yaml = format!(
            "version: \"1\"\nname: pub\nstart_at: Pub\nstates:\n  Pub:\n    type: task\n    action:\n      kind: git_publish\n      change_request_base: {bad:?}\n      change_request_title: t\n      change_request_body: b\n    end: true\n"
        );
        let err = parse_and_validate(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("not a valid branch name"),
            "expected invalid branch for {bad:?}, got: {err}"
        );
    }
    let ok = "version: \"1\"\nname: pub\nstart_at: Pub\nstates:\n  Pub:\n    type: task\n    action:\n      kind: git_publish\n      change_request_base: release/v1.0\n      change_request_title: t\n      change_request_body: \"line1\\nline2\"\n    end: true\n";
    assert!(parse_and_validate(ok).is_ok());
    assert!(factory_dsl::is_valid_branch("user@branch"));
}

#[test]
fn fail_error_code_and_change_request_text_reject_control_chars_and_blank() {
    for bad_code in ["   ", "BAD\0CODE", "BAD\nCODE", "BAD\x1bCODE"] {
        let yaml = format!(
            "version: \"1\"\nname: fail-test\nstart_at: Bad\nstates:\n  Bad:\n    type: fail\n    error_code: {bad_code:?}\n    cause: something failed\n"
        );
        assert!(
            parse_and_validate(&yaml).is_err(),
            "expected rejection for fail.error_code {bad_code:?}"
        );
    }

    for bad_title in ["   ", "title\0x", "line1\nline2", "bad\x07title"] {
        let yaml = format!(
            "version: \"1\"\nname: pub\nstart_at: Pub\nstates:\n  Pub:\n    type: task\n    action:\n      kind: git_publish\n      change_request_base: main\n      change_request_title: {bad_title:?}\n      change_request_body: valid body\n    end: true\n"
        );
        assert!(
            parse_and_validate(&yaml).is_err(),
            "expected rejection for change_request_title {bad_title:?}"
        );
    }

    for bad_body in ["   ", "body\0x", "body\x1b[31m"] {
        let yaml = format!(
            "version: \"1\"\nname: pub\nstart_at: Pub\nstates:\n  Pub:\n    type: task\n    action:\n      kind: git_publish\n      change_request_base: main\n      change_request_title: valid title\n      change_request_body: {bad_body:?}\n    end: true\n"
        );
        assert!(
            parse_and_validate(&yaml).is_err(),
            "expected rejection for change_request_body {bad_body:?}"
        );
    }
}

#[test]
fn command_env_round_trip_hash_and_validation() {
    let no_env = "version: \"1\"\nname: cmd\ndefault_max_output_bytes: 1048576\nstart_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n    end: true\n";
    let def_no_env = parse_and_validate(no_env).unwrap();
    assert!(!canonical_json(&def_no_env).unwrap().contains("\"env\""));

    let yaml_a = "version: \"1\"\nname: cmd\ndefault_max_output_bytes: 1048576\nstart_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      env:\n        Z_VAR: two\n        PYTHONPATH: src\n      argv: [\"python3\", \"-m\", \"unittest\"]\n    end: true\n";
    let yaml_b = "version: \"1\"\nname: cmd\ndefault_max_output_bytes: 1048576\nstart_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      env:\n        PYTHONPATH: src\n        Z_VAR: two\n      argv: [\"python3\", \"-m\", \"unittest\"]\n    end: true\n";
    let def_a = parse_and_validate(yaml_a).unwrap();
    let def_b = parse_and_validate(yaml_b).unwrap();
    assert_eq!(
        canonical_sha256(&def_a).unwrap(),
        canonical_sha256(&def_b).unwrap()
    );
    let reparsed = parse_and_validate(&factory_dsl::to_yaml(&def_a).unwrap()).unwrap();
    assert_eq!(reparsed, def_a);

    for (k, v) in [
        ("", "ok"),
        ("BAD=KEY", "ok"),
        ("1BAD", "ok"),
        ("BAD KEY", "ok"),
        ("A\0B", "ok"),
        ("GOOD", "bad\0val"),
    ] {
        let yaml = format!(
            "version: \"1\"\nname: cmd\ndefault_max_output_bytes: 1048576\nstart_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      env:\n        {k:?}: {v:?}\n      argv: [\"true\"]\n    end: true\n"
        );
        assert!(
            parse_and_validate(&yaml).is_err(),
            "expected rejection for env ({k:?}, {v:?})"
        );
    }
}

#[test]
fn harness_tasks_require_effective_output_limit() {
    let task_yaml = |extra: &str| {
        format!(
            "version: \"1\"\nname: lim\n{extra}start_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n    end: true\n"
        )
    };
    // No workflow default and no step override: abort (no factory default).
    let err = parse_and_validate(&task_yaml("")).unwrap_err();
    assert!(
        err.to_string().contains("default_max_output_bytes"),
        "missing default must abort: {err}"
    );
    // Workflow default satisfies validation.
    assert!(parse_and_validate(&task_yaml("default_max_output_bytes: 1048576\n")).is_ok());
    // Explicit per-step limit on every harness task satisfies validation without a workflow default.
    let step_only = task_yaml("").replace(
        "argv: [\"true\"]",
        "argv: [\"true\"]\n      max_output_bytes: 1048576",
    );
    assert!(parse_and_validate(&step_only).is_ok());
    // Missing limit on a second harness step still fails when no workflow default is set.
    let partial = r#"
version: "1"
name: partial
start_at: First
states:
  First:
    type: task
    action:
      kind: command
      argv: ["true"]
      max_output_bytes: 1048576
    next: Second
  Second:
    type: task
    action:
      kind: command
      argv: ["true"]
    end: true
"#;
    let err = parse_and_validate(partial).unwrap_err();
    assert!(err.to_string().contains("Second"));
    // Workflows without harness tasks (including git_publish-only) need no default.
    let pass_only =
        "version: \"1\"\nname: plain\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    assert!(parse_and_validate(pass_only).is_ok());
    let git_publish_only = r#"
version: "1"
name: publish-only
start_at: Publish
states:
  Publish:
    type: task
    action:
      kind: git_publish
    end: true
"#;
    assert!(parse_and_validate(git_publish_only).is_ok());
}

#[test]
fn output_limits_must_stay_within_factory_maximum() {
    let with_default = |default: &str| {
        format!(
            "version: \"1\"\nname: lim\ndefault_max_output_bytes: {default}\nstart_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n    end: true\n"
        )
    };
    for bad in ["0", "10485761"] {
        let err = parse_and_validate(&with_default(bad)).unwrap_err();
        assert!(
            err.to_string().contains("1..=10485760"),
            "workflow default {bad} must be rejected: {err}"
        );
    }
    assert!(parse_and_validate(&with_default("10485760")).is_ok());
    // Per-step overrides of 0 or over the factory maximum are rejected too.
    for bad in ["0", "99999999"] {
        let step_bad = with_default("1048576").replace(
            "argv: [\"true\"]",
            &format!("argv: [\"true\"]\n      max_output_bytes: {bad}"),
        );
        let err = parse_and_validate(&step_bad).unwrap_err();
        assert!(
            err.to_string().contains("max_output_bytes"),
            "step override {bad} must be rejected: {err}"
        );
    }
    // Per-step override within the factory maximum validates.
    let step_ok = with_default("1048576").replace(
        "argv: [\"true\"]",
        "argv: [\"true\"]\n      max_output_bytes: 2097152",
    );
    assert!(parse_and_validate(&step_ok).is_ok());
}

#[test]
fn grandfathered_definitions_parse_existing_but_not_strict() {
    // Persisted before output limits became mandatory: no limits anywhere.
    let legacy = "version: \"1\"\nname: legacy\nstart_at: Run\nstates:\n  Run:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n    end: true\n";
    assert!(parse_and_validate(legacy).is_err());
    let def = parse_and_validate_existing(legacy).expect("legacy must stay readable");
    assert_eq!(def.name, "legacy");
    assert!(def.states.contains_key("Run"));
    // Structural rules still apply to existing definitions.
    let broken = legacy.replace("start_at: Run", "start_at: Gone");
    assert!(parse_and_validate_existing(&broken).is_err());
    // Specified values are still range-checked.
    let bad_value = legacy.replace(
        "argv: [\"true\"]",
        "argv: [\"true\"]\n      max_output_bytes: 0",
    );
    assert!(parse_and_validate_existing(&bad_value).is_err());
}

#[test]
fn choice_on_stdout_is_rejected() {
    // `stdout` never reaches a Choice state, so this workflow could
    // never take the `no` branch; validation must refuse it.
    let yaml = r#"
version: "1"
name: stdout-choice
start_at: Decide
states:
  Decide:
    type: choice
    choices:
      - condition:
          string_equals:
            variable: $.stdout
            value: "no"
        next: Done
    default: Done
  Done:
    type: succeed
"#;
    let err = parse_and_validate(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("$.stdout"), "{msg}");
    assert!(msg.contains("exit_code"), "{msg}");
}

#[test]
fn git_publish_with_placeholder_only_title_is_rejected() {
    let yaml = r#"
version: "1"
name: placeholder-title
start_at: Publish
states:
  Publish:
    type: task
    action:
      kind: git_publish
      change_request_base: main
      change_request_title: "{{work_item.title}}"
      change_request_body: "Body"
    end: true
"#;
    let err = parse_and_validate(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("placeholder"), "{msg}");
}

#[test]
fn artifact_wiring_is_checked_against_outputs() {
    let ghost_input = r#"
version: "1"
name: ghost-input
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: command
      argv: ["true"]
      outputs: ["a.md"]
    next: B
  B:
    type: task
    action:
      kind: command
      argv: ["true"]
      inputs: ["ghost.md"]
    end: true
"#;
    let msg = parse_and_validate(ghost_input).unwrap_err().to_string();
    assert!(msg.contains("never produced"), "{msg}");

    let ghost_plan = r#"
version: "1"
name: ghost-plan
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: command
      argv: ["true"]
    next: Gate
  Gate:
    type: wait_for_approval
    prompt: "ok?"
    plan_artifact: "ghost.md"
    on_approve: Done
    on_reject: Done
  Done:
    type: succeed
"#;
    let msg = parse_and_validate(ghost_plan).unwrap_err().to_string();
    assert!(msg.contains("plan_artifact"), "{msg}");
    assert!(msg.contains("never produced"), "{msg}");

    let unbound = r#"
version: "1"
name: unbound
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: p
      require_approval_binding: true
    end: true
"#;
    let msg = parse_and_validate(unbound).unwrap_err().to_string();
    assert!(msg.contains("require_approval_binding"), "{msg}");
}

#[test]
fn omp_yolo_with_network_disabled_is_rejected() {
    let yaml = r#"
version: "1"
name: offline-model
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: p
      network: disabled
    end: true
"#;
    let msg = parse_and_validate(yaml).unwrap_err().to_string();
    assert!(msg.contains("network: enabled"), "{msg}");
}

#[test]
fn publish_revision_on_a_read_only_workspace_is_rejected() {
    for action in [
        "kind: command\n      argv: [\"true\"]\n      workspace: read_only\n      publish_revision: true",
        "kind: omp_yolo\n      model: anthropic/claude-sonnet-4-5\n      prompt: p\n      publish_revision: true",
    ] {
        let yaml = format!(
            "version: \"1\"\nname: ro-publish\ndefault_max_output_bytes: 1024\nstart_at: A\nstates:\n  A:\n    type: task\n    action:\n      {action}\n    end: true\n"
        );
        let msg = parse_and_validate(&yaml).unwrap_err().to_string();
        assert!(msg.contains("writable_worktree"), "{msg}");
    }
}

#[test]
fn approval_binding_through_pass_state_is_accepted() {
    // gate -> Pass (no result) -> task carries the binding: Pass forwards
    // its input, which includes `binding` (METADATA_KEYS).
    let yaml = r#"
version: "1"
name: gated-pass
default_max_output_bytes: 1024
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: command
      argv: ["true"]
      outputs: ["plan.md"]
    next: Gate
  Gate:
    type: wait_for_approval
    prompt: "ok?"
    on_approve: Forward
    on_reject: Done
  Forward:
    type: pass
    next: Implement
  Implement:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: p
      require_approval_binding: true
    end: true
  Done:
    type: succeed
"#;
    assert!(parse_and_validate(yaml).is_ok());
}

#[test]
fn approval_binding_with_other_incoming_edge_is_rejected() {
    // Implement is a gate's on_approve target but Verify's catch also
    // routes to it; on that edge the input has no binding.
    let yaml = r#"
version: "1"
name: gated-loop
default_max_output_bytes: 1024
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: command
      argv: ["true"]
      outputs: ["plan.md"]
    next: Gate
  Gate:
    type: wait_for_approval
    prompt: "ok?"
    on_approve: Implement
    on_reject: Done
  Implement:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: p
      require_approval_binding: true
    next: Verify
  Verify:
    type: task
    action:
      kind: command
      argv: ["true"]
    catch:
      - error_equals: ["NonZeroExitCode"]
        next: Implement
    end: true
  Done:
    type: succeed
"#;
    let msg = parse_and_validate(yaml).unwrap_err().to_string();
    assert!(msg.contains("require_approval_binding"), "{msg}");
}

#[test]
fn invalid_output_schema_is_rejected() {
    let workflow = |schema: &str| {
        format!(
            r#"
version: "1"
name: bad-schema
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: p
      output_schema: '{schema}'
    end: true
"#
        )
    };
    for schema in ["{\"type\":", "{\"type\":\"objekt\"}", "not json", "[]"] {
        let msg = parse_and_validate(&workflow(schema))
            .unwrap_err()
            .to_string();
        assert!(msg.contains("output_schema"), "{msg}");
    }
    assert!(parse_and_validate(&workflow("{\"type\":\"object\"}")).is_ok());
}

#[test]
fn reserved_command_env_is_rejected() {
    for var in ["PATH", "HOME", "HTTP_PROXY", "https_proxy"] {
        let yaml = format!(
            "version: \"1\"\nname: reserved-env\ndefault_max_output_bytes: 1024\nstart_at: A\nstates:\n  A:\n    type: task\n    action:\n      kind: command\n      argv: [\"true\"]\n      env:\n        {var}: /evil\n    end: true\n"
        );
        let msg = parse_and_validate(&yaml).unwrap_err().to_string();
        assert!(msg.contains(var), "{msg}");
    }
}

#[test]
fn catch_on_unreachable_error_code_is_rejected() {
    let yaml = r#"
version: "1"
name: dead-catch
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: command
      argv: ["true"]
    catch:
      - error_equals: ["BudgetExceeded"]
        next: Done
    end: true
  Done:
    type: succeed
"#;
    let msg = parse_and_validate(yaml).unwrap_err().to_string();
    assert!(msg.contains("BudgetExceeded"), "{msg}");
}

#[test]
fn input_produced_only_by_later_state_is_rejected() {
    let yaml = r#"
version: "1"
name: late-input
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: command
      argv: ["true"]
      inputs: ["x.md"]
    next: B
  B:
    type: task
    action:
      kind: command
      argv: ["true"]
      outputs: ["x.md"]
    end: true
"#;
    let msg = parse_and_validate(yaml).unwrap_err().to_string();
    assert!(msg.contains("never produced"), "{msg}");
}

#[test]
fn host_provided_snapshot_inputs_are_accepted() {
    let yaml = r#"
version: "1"
name: snapshot-inputs
default_max_output_bytes: 1024
start_at: Plan
states:
  Plan:
    type: task
    action:
      kind: command
      argv: ["true"]
      outputs: ["plan.md"]
    next: Review
  Review:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: p
      include_workflow_snapshot: true
      inputs: ["plan.md", "workflow.yaml", "workflow-review.md"]
    end: true
"#;
    assert!(parse_and_validate(yaml).is_ok());
}

#[test]
fn unknown_placeholders_are_rejected() {
    // omp_yolo prompt: misspelled run.* placeholder.
    let prompt_yaml = r#"
version: "1"
name: bad-placeholder
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: '{{run.promt}}'
    end: true
"#;
    let msg = parse_and_validate(prompt_yaml).unwrap_err().to_string();
    assert!(msg.contains("run.promt"), "{msg}");

    // git_publish title: run.* is never substituted there.
    let title_yaml = r#"
version: "1"
name: bad-title-placeholder
start_at: Publish
states:
  Publish:
    type: task
    action:
      kind: git_publish
      change_request_base: main
      change_request_title: 'Factory: {{run.prompt}}'
      change_request_body: "Body"
    end: true
"#;
    let msg = parse_and_validate(title_yaml).unwrap_err().to_string();
    assert!(msg.contains("run.prompt"), "{msg}");

    // git_publish body: misspelled work_item.* placeholder.
    let body_yaml = r#"
version: "1"
name: bad-body-placeholder
start_at: Publish
states:
  Publish:
    type: task
    action:
      kind: git_publish
      change_request_base: main
      change_request_title: "Title"
      change_request_body: '{{work_item.titel}}'
    end: true
"#;
    let msg = parse_and_validate(body_yaml).unwrap_err().to_string();
    assert!(msg.contains("work_item.titel"), "{msg}");

    // Known placeholders in each field validate.
    let ok_yaml = r#"
version: "1"
name: good-placeholders
default_max_output_bytes: 1024
start_at: A
states:
  A:
    type: task
    action:
      kind: omp_yolo
      model: anthropic/claude-sonnet-4-5
      prompt: '{{run.prompt}} {{work_item.title}}'
    next: Publish
  Publish:
    type: task
    action:
      kind: git_publish
      change_request_base: main
      change_request_title: 'Fix {{work_item.issue_number}}'
      change_request_body: 'See {{work_item.title}} at {{work_item.url}}'
    end: true
"#;
    assert!(parse_and_validate(ok_yaml).is_ok());
}
