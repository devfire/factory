//! Cross-checks artifact wiring and approval-binding reachability.
//!
//! Inputs must be produced on some path from `start_at` to the consuming
//! state (a producer that only runs afterwards can never satisfy
//! `load_extra_inputs`), and a task with `require_approval_binding: true`
//! must be reachable only via paths that carry the approval binding: an
//! `on_approve` edge, or `pass` (without a replacement `result`) /
//! `choice` states that are themselves reached only that way. Those are
//! the only hops that forward the binding in `input_json`.

use crate::ast::{StateDef, TaskAction, WORKFLOW_REVIEW_PATH, WORKFLOW_SNAPSHOT_PATH, WorkflowDef};
use crate::validate::{is_valid_relative_artifact_path, outgoing_targets};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Cross-checks artifact wiring: every `inputs` entry and every
/// `wait_for_approval.plan_artifact` must be produced on a path from
/// `start_at` before the consuming state, and a task with
/// `require_approval_binding: true` must be reachable only via
/// binding-carrying paths.
pub(crate) fn validate_artifact_wiring(def: &WorkflowDef, issues: &mut Vec<String>) {
    let start_exists = def.states.contains_key(&def.start_at);
    let carrying = binding_carrying_states(def);
    for (name, state) in &def.states {
        match state {
            StateDef::Task(task) => {
                let (inputs, host_provided): (&[String], bool) = match &task.action {
                    TaskAction::OmpYolo(action) => {
                        (&action.inputs, action.include_workflow_snapshot)
                    }
                    TaskAction::Command(action) => (&action.inputs, false),
                    TaskAction::GitPublish(_) => (&[], false),
                };
                if start_exists {
                    for path in inputs {
                        if !is_valid_relative_artifact_path(path) {
                            continue;
                        }
                        if host_provided
                            && (path == WORKFLOW_SNAPSHOT_PATH || path == WORKFLOW_REVIEW_PATH)
                        {
                            continue;
                        }
                        if !produced_before(def, name, path) {
                            issues.push(format!(
                                "state `{name}`: `inputs` entry `{path}` is never produced \
                                 by any state on a path from `{}` before this state",
                                def.start_at
                            ));
                        }
                    }
                }
                if let TaskAction::OmpYolo(action) = &task.action
                    && action.require_approval_binding
                    && !carrying.contains(name.as_str())
                {
                    issues.push(format!(
                        "state `{name}`: `require_approval_binding: true` needs every \
                         incoming path to carry the approval binding (an `on_approve` edge, \
                         or via `pass`/`choice` states reached only that way)"
                    ));
                }
            }
            StateDef::WaitForApproval(wait)
                if start_exists
                    && is_valid_relative_artifact_path(&wait.plan_artifact)
                    && !produced_before(def, name, &wait.plan_artifact) =>
            {
                issues.push(format!(
                    "state `{name}`: `plan_artifact` `{}` is never produced by any state \
                     on a path from `{}` before this state",
                    wait.plan_artifact, def.start_at
                ));
            }
            StateDef::WaitForApproval(_)
            | StateDef::Choice(_)
            | StateDef::Pass(_)
            | StateDef::Succeed(_)
            | StateDef::Fail(_) => {}
        }
    }
}

/// Whether `state` writes `artifact` (`outputs` or a catch
/// `failure_artifact`).
fn state_produces(state: &StateDef, artifact: &str) -> bool {
    let StateDef::Task(task) = state else {
        return false;
    };
    let outputs: &[String] = match &task.action {
        TaskAction::OmpYolo(action) => &action.outputs,
        TaskAction::Command(action) => &action.outputs,
        TaskAction::GitPublish(_) => &[],
    };
    outputs.iter().any(|path| path == artifact)
        || task
            .catch
            .iter()
            .any(|rule| rule.failure_artifact.as_deref() == Some(artifact))
}

/// Whether some path from `start_at` to `consumer` passes a state that
/// produces `artifact` strictly before `consumer`.
fn produced_before(def: &WorkflowDef, consumer: &str, artifact: &str) -> bool {
    // BFS over (state, produced-so-far); the flag matters because a
    // cycle can revisit a state after producing.
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert((def.start_at.as_str(), false));
    queue.push_back((def.start_at.as_str(), false));
    while let Some((node, produced)) = queue.pop_front() {
        if node == consumer && produced {
            return true;
        }
        let Some(state) = def.states.get(node) else {
            continue;
        };
        let produced = produced || state_produces(state, artifact);
        for next in outgoing_targets(state) {
            if def.states.contains_key(next) && visited.insert((next, produced)) {
                queue.push_back((next, produced));
            }
        }
    }
    false
}

/// Incoming edges per target: `(source state, is on_approve edge)`.
fn incoming_edges(def: &WorkflowDef) -> BTreeMap<&str, Vec<(&str, bool)>> {
    let mut incoming: BTreeMap<&str, Vec<(&str, bool)>> = BTreeMap::new();
    for (name, state) in &def.states {
        match state {
            StateDef::Task(task) => {
                if let Some(next) = &task.next {
                    incoming.entry(next).or_default().push((name, false));
                }
                for rule in &task.catch {
                    incoming.entry(&rule.next).or_default().push((name, false));
                }
            }
            StateDef::WaitForApproval(wait) => {
                incoming
                    .entry(wait.on_approve.as_str())
                    .or_default()
                    .push((name, true));
                incoming
                    .entry(wait.on_reject.as_str())
                    .or_default()
                    .push((name, false));
            }
            StateDef::Choice(choice) => {
                for rule in &choice.choices {
                    incoming
                        .entry(rule.next.as_str())
                        .or_default()
                        .push((name, false));
                }
                if let Some(default) = &choice.default {
                    incoming
                        .entry(default.as_str())
                        .or_default()
                        .push((name, false));
                }
            }
            StateDef::Pass(pass) => {
                if let Some(next) = &pass.next {
                    incoming
                        .entry(next.as_str())
                        .or_default()
                        .push((name, false));
                }
            }
            StateDef::Succeed(_) | StateDef::Fail(_) => {}
        }
    }
    incoming
}

/// Whether `state` forwards its input (and therefore the approval
/// binding) to its successors: `pass` without a replacement `result`,
/// and `choice`. Tasks produce a fresh output that does not forward the
/// binding.
fn is_passthrough(state: &StateDef) -> bool {
    match state {
        StateDef::Pass(pass) => pass.result.is_none(),
        StateDef::Choice(_) => true,
        StateDef::Task(_)
        | StateDef::WaitForApproval(_)
        | StateDef::Succeed(_)
        | StateDef::Fail(_) => false,
    }
}

/// States whose `input_json` always carries the approval binding: every
/// incoming edge is an `on_approve` edge (the approval decision injects
/// the binding) or comes from a pass-through state whose own input always
/// carries it. The start state never carries: a run starts there without
/// an approval. Fixpoint over incoming edges.
fn binding_carrying_states(def: &WorkflowDef) -> BTreeSet<&str> {
    let incoming = incoming_edges(def);
    let mut carrying = BTreeSet::new();
    loop {
        let mut changed = false;
        for name in def.states.keys() {
            if carrying.contains(name.as_str()) || name == &def.start_at {
                continue;
            }
            let Some(edges) = incoming.get(name.as_str()) else {
                continue;
            };
            let edge_carries = |source: &str, on_approve: bool| {
                on_approve
                    || (carrying.contains(source)
                        && def.states.get(source).is_some_and(is_passthrough))
            };
            if !edges.is_empty()
                && edges
                    .iter()
                    .all(|(source, on_approve)| edge_carries(source, *on_approve))
            {
                carrying.insert(name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    carrying
}
