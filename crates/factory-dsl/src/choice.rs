use crate::ast::{ChoiceCondition, ChoiceState};
use crate::error::DslError;
use crate::validate::MAX_CHOICE_DEPTH;
use serde_json::Value;

/// Evaluates a [`ChoiceState`] against a JSON context and returns the matched next state name.
///
/// # Errors
///
/// Returns [`DslError::ChoiceEval`] when no choice rule matches and the state has no
/// `default` target, or when a nested condition exceeds the maximum choice depth
/// (propagated from [`eval_condition`]).
pub fn eval_choice(
    state_name: &str,
    choice: &ChoiceState,
    context: &Value,
) -> Result<String, DslError> {
    for rule in &choice.choices {
        if eval_condition(state_name, &rule.condition, context, 1)? {
            return Ok(rule.next.clone());
        }
    }
    if let Some(ref default_target) = choice.default {
        return Ok(default_target.clone());
    }
    Err(DslError::ChoiceEval {
        state: state_name.to_owned(),
        reason: "no choice rule matched and no default state is configured".to_owned(),
    })
}

/// Evaluates a single [`ChoiceCondition`] with bounded recursion depth.
///
/// # Errors
///
/// Returns [`DslError::ChoiceEval`] when `depth` (including depth added by nested
/// `And`, `Or`, or `Not` conditions) exceeds `MAX_CHOICE_DEPTH`.
pub fn eval_condition(
    state_name: &str,
    cond: &ChoiceCondition,
    context: &Value,
    depth: usize,
) -> Result<bool, DslError> {
    if depth > MAX_CHOICE_DEPTH {
        return Err(DslError::ChoiceEval {
            state: state_name.to_owned(),
            reason: format!("condition depth exceeds limit {MAX_CHOICE_DEPTH}"),
        });
    }

    match cond {
        ChoiceCondition::And(children) => {
            for child in children {
                if !eval_condition(state_name, child, context, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        ChoiceCondition::Or(children) => {
            for child in children {
                if eval_condition(state_name, child, context, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        ChoiceCondition::Not(inner) => {
            Ok(!eval_condition(state_name, inner, context, depth + 1)?)
        }
        ChoiceCondition::StringEquals { variable, value } => {
            Ok(resolve_path(context, variable).and_then(Value::as_str) == Some(value.as_str()))
        }
        ChoiceCondition::NumericEquals { variable, value } => {
            Ok(resolve_path(context, variable)
                .and_then(Value::as_f64)
                .is_some_and(|n| (n - *value).abs() <= f64::EPSILON))
        }
        ChoiceCondition::NumericLessThan { variable, value } => {
            Ok(resolve_path(context, variable)
                .and_then(Value::as_f64)
                .is_some_and(|n| n < *value))
        }
        ChoiceCondition::NumericGreaterThan { variable, value } => {
            Ok(resolve_path(context, variable)
                .and_then(Value::as_f64)
                .is_some_and(|n| n > *value))
        }
        ChoiceCondition::BooleanEquals { variable, value } => {
            Ok(resolve_path(context, variable).and_then(Value::as_bool) == Some(*value))
        }
        ChoiceCondition::IsPresent { variable, value } => {
            Ok(resolve_path(context, variable).is_some() == *value)
        }
    }
}

/// Resolves a `$` or `$.a.b.c` path against a JSON value without panicking.
#[must_use]
pub fn resolve_path<'a>(context: &'a Value, path: &str) -> Option<&'a Value> {
    if path == "$" {
        return Some(context);
    }
    let rest = path.strip_prefix("$.")?;
    let mut current = context;
    for segment in rest.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}
