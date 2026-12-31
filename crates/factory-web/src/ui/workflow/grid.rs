use std::collections::{BTreeSet, HashMap, VecDeque};

use factory_dsl::{StateDef, WorkflowDef};

use super::edges::{RawEdge, RawEdgeKind, edge_priority};

pub(super) struct GridAssignment {
    pub ordered_names: Vec<String>,
    pub grid_pos: HashMap<String, (usize, usize)>,
    pub occupied: BTreeSet<(usize, usize)>,
}

fn first_free_row(
    occupied: &BTreeSet<(usize, usize)>,
    col: usize,
    start_row: usize,
) -> (usize, usize) {
    let mut row = start_row;
    while occupied.contains(&(col, row)) {
        row += 1;
    }
    (col, row)
}

pub(super) fn assign_grid_cells(
    def: &WorkflowDef,
    raw_edges: &[RawEdge],
    dfs_order: &[String],
) -> GridAssignment {
    // Main happy-path spine on Row 0.
    let mut spine: Vec<String> = Vec::new();
    let mut spine_set: BTreeSet<String> = BTreeSet::new();
    if def.states.contains_key(&def.start_at) {
        let mut current = def.start_at.clone();
        while spine_set.insert(current.clone()) {
            spine.push(current.clone());
            let next_on_spine = raw_edges
                .iter()
                .filter(|e| {
                    e.from == current
                        && !e.is_back
                        && !spine_set.contains(&e.to)
                        && !matches!(e.kind, RawEdgeKind::Catch | RawEdgeKind::Reject)
                        && !matches!(def.states.get(&e.to), Some(StateDef::Fail(_)))
                })
                .min_by_key(|e| edge_priority(e.kind))
                .map(|e| e.to.clone());
            match next_on_spine {
                Some(next) => current = next,
                None => break,
            }
        }
    }

    let mut grid_pos: HashMap<String, (usize, usize)> = HashMap::new();
    let mut occupied: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (col, name) in spine.iter().enumerate() {
        grid_pos.insert(name.clone(), (col, 0));
        occupied.insert((col, 0));
    }

    let mut fwd_out: HashMap<&str, Vec<&RawEdge>> = HashMap::new();
    let mut fwd_in: HashMap<&str, Vec<&RawEdge>> = HashMap::new();
    for edge in raw_edges {
        if !edge.is_back {
            fwd_out.entry(edge.from.as_str()).or_default().push(edge);
            fwd_in.entry(edge.to.as_str()).or_default().push(edge);
        }
    }
    for list in fwd_out.values_mut() {
        list.sort_by_key(|e| {
            let is_fail = matches!(def.states.get(&e.to), Some(StateDef::Fail(_)));
            (is_fail, edge_priority(e.kind))
        });
    }

    // Rank non-spine nodes from their earliest placed parent so recovery nodes
    // (like PlanRevise) sit under Decide rather than pushed past ApprovePlan.
    let mut queue: VecDeque<String> = spine.iter().cloned().collect();
    while let Some(u) = queue.pop_front() {
        let Some(children) = fwd_out.get(u.as_str()) else {
            continue;
        };
        for edge in children {
            let target = &edge.to;
            if grid_pos.contains_key(target) {
                continue;
            }
            let (p_col, p_row) = fwd_in
                .get(target.as_str())
                .into_iter()
                .flatten()
                .filter_map(|e| grid_pos.get(&e.from).copied())
                .min_by_key(|&(col, row)| (col, row))
                .or_else(|| grid_pos.get(&u).copied())
                .unwrap_or((0, 0));
            let is_fail = matches!(def.states.get(target), Some(StateDef::Fail(_)));

            let cell = if p_row == 0 {
                if is_fail {
                    first_free_row(&occupied, p_col + 1, 1)
                } else if !occupied.contains(&(p_col, 1)) {
                    (p_col, 1)
                } else if !occupied.contains(&(p_col + 1, 1)) {
                    (p_col + 1, 1)
                } else {
                    first_free_row(&occupied, p_col, 1)
                }
            } else {
                first_free_row(&occupied, p_col + 1, p_row)
            };
            grid_pos.insert(target.clone(), cell);
            occupied.insert(cell);
            queue.push_back(target.clone());
        }
    }

    for name in dfs_order {
        if !grid_pos.contains_key(name) {
            let max_col = grid_pos.values().map(|&(c, _)| c).max().unwrap_or(0);
            let cell = first_free_row(&occupied, max_col, 1);
            grid_pos.insert(name.clone(), cell);
            occupied.insert(cell);
        }
    }

    let mut ordered_names = Vec::with_capacity(def.states.len());
    ordered_names.extend(spine);
    for name in dfs_order {
        if !spine_set.contains(name) {
            ordered_names.push(name.clone());
        }
    }
    GridAssignment {
        ordered_names,
        grid_pos,
        occupied,
    }
}
