use factory_dsl::{ChoiceCondition, StateDef, WorkflowDef};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RawEdgeKind {
    Primary,
    Approve,
    Reject,
    Choice,
    Default,
    Catch,
}

pub(super) struct RawEdge {
    pub from: String,
    pub to: String,
    pub kind: RawEdgeKind,
    pub label: String,
    pub tooltip: String,
    pub is_back: bool,
}

pub(super) const fn edge_priority(kind: RawEdgeKind) -> u8 {
    match kind {
        RawEdgeKind::Primary => 0,
        RawEdgeKind::Approve => 1,
        RawEdgeKind::Choice => 2,
        RawEdgeKind::Default => 3,
        RawEdgeKind::Reject => 4,
        RawEdgeKind::Catch => 5,
    }
}

fn strip_var_prefix(variable: &str) -> &str {
    variable
        .strip_prefix("$.structured_output.")
        .or_else(|| variable.strip_prefix("$."))
        .unwrap_or(variable)
}

fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e12 {
        format!("{v:.0}")
    } else {
        format!("{v}")
    }
}

fn format_condition_short(cond: &ChoiceCondition) -> String {
    match cond {
        ChoiceCondition::StringEquals { variable, value } => {
            let var = strip_var_prefix(variable);
            if var == "verdict" {
                value.clone()
            } else {
                format!("{var} = {value}")
            }
        }
        ChoiceCondition::NumericEquals { variable, value } => {
            format!("{} = {}", strip_var_prefix(variable), fmt_num(*value))
        }
        ChoiceCondition::NumericLessThan { variable, value } => {
            let var = strip_var_prefix(variable);
            let short = if var == "visit_index" { "visit" } else { var };
            format!("{short} < {}", fmt_num(*value))
        }
        ChoiceCondition::NumericGreaterThan { variable, value } => {
            let var = strip_var_prefix(variable);
            let short = if var == "visit_index" { "visit" } else { var };
            format!("{short} > {}", fmt_num(*value))
        }
        ChoiceCondition::BooleanEquals { variable, value } => {
            let var = strip_var_prefix(variable);
            if *value {
                var.to_owned()
            } else {
                format!("!{var}")
            }
        }
        ChoiceCondition::IsPresent { variable, value } => {
            let var = strip_var_prefix(variable);
            if *value {
                format!("has {var}")
            } else {
                format!("no {var}")
            }
        }
        ChoiceCondition::Not(inner) => format!("not ({})", format_condition_short(inner)),
        ChoiceCondition::And(items) => items
            .iter()
            .map(format_condition_short)
            .collect::<Vec<_>>()
            .join(" · "),
        ChoiceCondition::Or(items) => items
            .iter()
            .map(format_condition_short)
            .collect::<Vec<_>>()
            .join(" | "),
    }
}

fn truncate_label(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    let mut out: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub(super) fn extract_raw_edges(def: &WorkflowDef) -> Vec<RawEdge> {
    let mut raw = Vec::new();
    for (name, state) in &def.states {
        match state {
            StateDef::Task(task) => {
                if let Some(next) = &task.next {
                    raw.push(RawEdge {
                        from: name.clone(),
                        to: next.clone(),
                        kind: RawEdgeKind::Primary,
                        label: String::new(),
                        tooltip: format!("{name} → {next}"),
                        is_back: false,
                    });
                }
                for catch in &task.catch {
                    let err_label = catch
                        .error_equals
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "Catch".to_owned());
                    let all_errs = catch.error_equals.join(", ");
                    raw.push(RawEdge {
                        from: name.clone(),
                        to: catch.next.clone(),
                        kind: RawEdgeKind::Catch,
                        label: truncate_label(&err_label, 22),
                        tooltip: format!("Catch ({all_errs}) → {}", catch.next),
                        is_back: false,
                    });
                }
            }
            StateDef::WaitForApproval(gate) => {
                raw.push(RawEdge {
                    from: name.clone(),
                    to: gate.on_approve.clone(),
                    kind: RawEdgeKind::Approve,
                    label: "Approve".to_owned(),
                    tooltip: format!("Approve → {}", gate.on_approve),
                    is_back: false,
                });
                raw.push(RawEdge {
                    from: name.clone(),
                    to: gate.on_reject.clone(),
                    kind: RawEdgeKind::Reject,
                    label: "Reject".to_owned(),
                    tooltip: format!("Reject → {}", gate.on_reject),
                    is_back: false,
                });
            }
            StateDef::Choice(choice) => {
                for rule in &choice.choices {
                    let full = format_condition_short(&rule.condition);
                    raw.push(RawEdge {
                        from: name.clone(),
                        to: rule.next.clone(),
                        kind: RawEdgeKind::Choice,
                        label: truncate_label(&full, 22),
                        tooltip: format!("{full} → {}", rule.next),
                        is_back: false,
                    });
                }
                if let Some(default) = &choice.default {
                    raw.push(RawEdge {
                        from: name.clone(),
                        to: default.clone(),
                        kind: RawEdgeKind::Default,
                        label: "default".to_owned(),
                        tooltip: format!("default → {default}"),
                        is_back: false,
                    });
                }
            }
            StateDef::Pass(pass) => {
                if let Some(next) = &pass.next {
                    raw.push(RawEdge {
                        from: name.clone(),
                        to: next.clone(),
                        kind: RawEdgeKind::Primary,
                        label: String::new(),
                        tooltip: format!("{name} → {next}"),
                        is_back: false,
                    });
                }
            }
            StateDef::Succeed(_) | StateDef::Fail(_) => {}
        }
    }
    coalesce_parallel_edges(raw)
}

/// Coalesces multiple edges sharing the same `(from, to)` pair (for example,
/// a fallback `Choice` rule and `Default` that both target `Escalate`) so two
/// curves never draw directly on top of each other.
fn coalesce_parallel_edges(raw: Vec<RawEdge>) -> Vec<RawEdge> {
    let mut coalesced: Vec<RawEdge> = Vec::with_capacity(raw.len());
    let mut index_by_pair: HashMap<(String, String), usize> = HashMap::new();
    for edge in raw {
        let key = (edge.from.clone(), edge.to.clone());
        if let Some(&idx) = index_by_pair.get(&key) {
            if let Some(existing) = coalesced.get_mut(idx) {
                if !edge.label.is_empty() && existing.label != edge.label {
                    if existing.label.is_empty() {
                        existing.label = edge.label;
                    } else if edge.kind == RawEdgeKind::Default {
                        "default".clone_into(&mut existing.label);
                    } else {
                        existing.label =
                            truncate_label(&format!("{} / {}", existing.label, edge.label), 24);
                    }
                }
                if !edge.tooltip.is_empty() {
                    existing.tooltip.push_str(" | ");
                    existing.tooltip.push_str(&edge.tooltip);
                }
            }
        } else {
            index_by_pair.insert(key, coalesced.len());
            coalesced.push(edge);
        }
    }
    coalesced
}

fn dfs_back_edges(
    node: &str,
    outgoing: &HashMap<&str, Vec<usize>>,
    edges: &[RawEdge],
    visited: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    dfs_order: &mut Vec<String>,
    back_flags: &mut [bool],
) {
    if !visited.insert(node.to_owned()) {
        return;
    }
    visiting.insert(node.to_owned());
    dfs_order.push(node.to_owned());
    if let Some(indices) = outgoing.get(node) {
        for &idx in indices {
            let Some(edge) = edges.get(idx) else {
                continue;
            };
            if visiting.contains(&edge.to) {
                if let Some(flag) = back_flags.get_mut(idx) {
                    *flag = true;
                }
            } else if !visited.contains(&edge.to) {
                dfs_back_edges(
                    &edge.to, outgoing, edges, visited, visiting, dfs_order, back_flags,
                );
            }
        }
    }
    visiting.remove(node);
}

/// Marks cyclic back-edges via DFS from `start_at`, visiting primary edges
/// before branch/recovery/catch edges so the main spine stays forward.
pub(super) fn mark_back_edges(def: &WorkflowDef, edges: &mut [RawEdge]) -> Vec<String> {
    let mut outgoing: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, edge) in edges.iter().enumerate() {
        outgoing.entry(edge.from.as_str()).or_default().push(idx);
    }
    for indices in outgoing.values_mut() {
        indices.sort_by_key(|&idx| {
            let kind = edges.get(idx).map_or(RawEdgeKind::Catch, |e| e.kind);
            let is_fail = edges
                .get(idx)
                .and_then(|e| def.states.get(&e.to))
                .is_some_and(|st| matches!(st, StateDef::Fail(_)));
            (is_fail, edge_priority(kind), idx)
        });
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut visiting: BTreeSet<String> = BTreeSet::new();
    let mut dfs_order: Vec<String> = Vec::with_capacity(def.states.len());
    let mut back_flags = vec![false; edges.len()];

    if def.states.contains_key(&def.start_at) {
        dfs_back_edges(
            &def.start_at,
            &outgoing,
            edges,
            &mut visited,
            &mut visiting,
            &mut dfs_order,
            &mut back_flags,
        );
    }
    for name in def.states.keys() {
        if !visited.contains(name) {
            dfs_back_edges(
                name,
                &outgoing,
                edges,
                &mut visited,
                &mut visiting,
                &mut dfs_order,
                &mut back_flags,
            );
        }
    }
    for (edge, is_back) in edges.iter_mut().zip(back_flags) {
        edge.is_back = is_back;
    }
    dfs_order
}
