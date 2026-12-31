use crate::ast::{StateDef, WorkflowDef};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) fn validate_graph_reachability(def: &WorkflowDef, issues: &mut Vec<String>) {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut reached_terminal = false;

    visited.insert(def.start_at.as_str());
    queue.push_back(def.start_at.as_str());

    while let Some(curr) = queue.pop_front() {
        let Some(state) = def.states.get(curr) else {
            continue;
        };
        if state.is_terminal() {
            reached_terminal = true;
        }
        for neighbor in outgoing_targets(state) {
            if def.states.contains_key(neighbor) && visited.insert(neighbor) {
                queue.push_back(neighbor);
            }
        }
    }

    for state_name in def.states.keys() {
        if !visited.contains(state_name.as_str()) {
            issues.push(format!(
                "state `{state_name}` is unreachable from `{}`",
                def.start_at
            ));
        }
    }

    if !reached_terminal {
        issues.push(
            "workflow has no reachable terminal state (`succeed`, `fail`, or `end: true`)"
                .to_owned(),
        );
    }

    // Trap-cycle check: every reachable non-terminal state must be able
    // to reach a terminal state (reverse BFS from reachable terminals).
    let can_reach_terminal: BTreeSet<&str> = {
        let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for name in &visited {
            if let Some(state) = def.states.get(*name) {
                for next in outgoing_targets(state) {
                    if visited.contains(next) {
                        reverse.entry(next).or_default().push(*name);
                    }
                }
            }
        }
        let mut good = BTreeSet::new();
        let mut queue = VecDeque::new();
        for name in &visited {
            if def.states.get(*name).is_some_and(StateDef::is_terminal) && good.insert(*name) {
                queue.push_back(*name);
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(preds) = reverse.get(curr) {
                for pred in preds {
                    if good.insert(*pred) {
                        queue.push_back(*pred);
                    }
                }
            }
        }
        good
    };
    for state_name in &visited {
        let Some(state) = def.states.get(*state_name) else {
            continue;
        };
        if !state.is_terminal() && !can_reach_terminal.contains(*state_name) {
            issues.push(format!(
                "state `{state_name}` is trapped in a cycle with no path to a terminal state"
            ));
        }
    }
}

/// All possible successors, in declaration order (normal path before fallback paths).
#[must_use]
pub fn outgoing_targets(state: &StateDef) -> Vec<&str> {
    match state {
        StateDef::Task(t) => {
            let mut out = Vec::new();
            if let Some(ref next) = t.next {
                out.push(next.as_str());
            }
            for catch in &t.catch {
                out.push(catch.next.as_str());
            }
            out
        }
        StateDef::WaitForApproval(w) => vec![w.on_approve.as_str(), w.on_reject.as_str()],
        StateDef::Choice(c) => {
            let mut out: Vec<&str> = c.choices.iter().map(|r| r.next.as_str()).collect();
            if let Some(ref default) = c.default {
                out.push(default.as_str());
            }
            out
        }
        StateDef::Pass(p) => p.next.as_deref().into_iter().collect(),
        StateDef::Succeed(_) | StateDef::Fail(_) => Vec::new(),
    }
}
