use crate::ast::{ChoiceCondition, ChoiceState, WorkflowDef};

use super::{MAX_CHILDREN, MAX_CHOICE_DEPTH, MAX_CHOICE_RULES, validate_target_exists};

pub(super) fn validate_choice_state(
    name: &str,
    choice: &ChoiceState,
    def: &WorkflowDef,
    issues: &mut Vec<String>,
) {
    if choice.choices.is_empty() {
        issues.push(format!(
            "state `{name}`: choice must have at least one rule"
        ));
    } else if choice.choices.len() > MAX_CHOICE_RULES {
        issues.push(format!(
            "state `{name}`: choice has {} rules (maximum {MAX_CHOICE_RULES})",
            choice.choices.len()
        ));
    }
    for rule in &choice.choices {
        validate_target_exists(name, "choices.next", &rule.next, def, issues);
        validate_condition(name, &rule.condition, 1, issues);
    }
    if let Some(ref default_target) = choice.default {
        validate_target_exists(name, "default", default_target, def, issues);
    }
}

fn validate_condition(
    state_name: &str,
    cond: &ChoiceCondition,
    depth: usize,
    issues: &mut Vec<String>,
) {
    if depth > MAX_CHOICE_DEPTH {
        issues.push(format!(
            "state `{state_name}`: choice condition exceeds max nesting depth {MAX_CHOICE_DEPTH}"
        ));
        return;
    }
    match cond {
        ChoiceCondition::And(children) | ChoiceCondition::Or(children) => {
            if children.is_empty() || children.len() > MAX_CHILDREN {
                issues.push(format!(
                    "state `{state_name}`: boolean combinator must have 1..={MAX_CHILDREN} children"
                ));
            }
            for child in children {
                validate_condition(state_name, child, depth + 1, issues);
            }
        }
        ChoiceCondition::Not(inner) => {
            validate_condition(state_name, inner, depth + 1, issues);
        }
        ChoiceCondition::StringEquals { variable, .. }
        | ChoiceCondition::BooleanEquals { variable, .. }
        | ChoiceCondition::IsPresent { variable, .. } => {
            validate_json_path(state_name, variable, issues);
        }
        ChoiceCondition::NumericEquals { variable, value }
        | ChoiceCondition::NumericLessThan { variable, value }
        | ChoiceCondition::NumericGreaterThan { variable, value } => {
            validate_json_path(state_name, variable, issues);
            if !value.is_finite() {
                issues.push(format!(
                    "state `{state_name}`: numeric comparison value must be finite"
                ));
            }
        }
    }
}

fn validate_json_path(state_name: &str, variable: &str, issues: &mut Vec<String>) {
    // `stdout` is deliberately withheld from Choice inputs at run time
    // (`build_transition_input` in factory-core), so a condition on it
    // can never match; point the author at fields that are provided.
    if variable == "$.stdout" || variable.starts_with("$.stdout.") {
        issues.push(format!(
            "state `{state_name}`: choice variable `{variable}` reads `stdout`, which is never provided to Choice states (use `$.exit_code` or `$.structured_output.*` instead)"
        ));
        return;
    }
    let valid = variable == "$"
        || variable.strip_prefix("$.").is_some_and(|rest| {
            !rest.is_empty()
                && rest.split('.').all(|seg| {
                    !seg.is_empty()
                        && seg
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
        });
    if !valid {
        issues.push(format!(
            "state `{state_name}`: invalid variable path `{variable}` (expected `$` or `$.field.subfield`)"
        ));
    }
}
