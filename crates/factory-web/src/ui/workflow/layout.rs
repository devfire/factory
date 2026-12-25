use factory_core::model::TaskStatus;
use factory_dsl::{StateDef, TaskAction, WorkflowDef};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use super::edges::{RawEdge, RawEdgeKind, edge_priority, extract_raw_edges, mark_back_edges};
use super::routing::{NodeRect, RoutedEdge, route_edge};
use super::{GraphEdge, Stage, Status};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RenderMode {
    Live,
    Preview,
}

pub(super) struct GraphLayout {
    pub stages: Vec<Stage>,
    pub edges: Vec<GraphEdge>,
    pub canvas_width: i32,
    pub canvas_height: i32,
}

impl GraphLayout {
    pub(super) fn empty() -> Self {
        Self {
            stages: Vec::new(),
            edges: Vec::new(),
            canvas_width: 0,
            canvas_height: 0,
        }
    }
}

struct GridAssignment {
    ordered_names: Vec<String>,
    grid_pos: HashMap<String, (usize, usize)>,
    occupied: BTreeSet<(usize, usize)>,
}

fn state_kind_str(state: &StateDef) -> &'static str {
    match state {
        StateDef::Task(_) => "task",
        StateDef::WaitForApproval(_) => "approval",
        StateDef::Choice(_) => "choice",
        StateDef::Pass(_) => "pass",
        StateDef::Succeed(_) => "succeed",
        StateDef::Fail(_) => "fail",
    }
}

fn icon(name: &str, state: &StateDef) -> &'static str {
    match state {
        StateDef::WaitForApproval(_) => "approval",
        StateDef::Choice(_) | StateDef::Pass(_) => "route",
        StateDef::Succeed(_) => "verify",
        StateDef::Fail(_) => "stop",
        StateDef::Task(task) => match task.action {
            TaskAction::Command { .. } => "verify",
            TaskAction::GitPublish { .. } => "publish",
            TaskAction::OmpYolo { .. } if name == "DraftPlan" => "plan",
            TaskAction::OmpYolo { .. } => "code",
        },
    }
}

fn state_sublabel(state: &StateDef) -> String {
    match state {
        StateDef::Task(task) => match &task.action {
            TaskAction::OmpYolo { .. } => "omp_yolo".to_owned(),
            TaskAction::Command { .. } => "command".to_owned(),
            TaskAction::GitPublish { .. } => "git_publish".to_owned(),
        },
        StateDef::WaitForApproval(_) => "approval gate".to_owned(),
        StateDef::Choice(c) => {
            if c.choices.len() == 1 {
                "choice · 1 rule".to_owned()
            } else {
                format!("choice · {} rules", c.choices.len())
            }
        }
        StateDef::Pass(_) => "pass".to_owned(),
        StateDef::Succeed(_) => "succeed".to_owned(),
        StateDef::Fail(f) => f.error_code.clone(),
    }
}

fn node_dimensions(name: &str, state: &StateDef, expanded: bool) -> (i32, i32) {
    if expanded {
        return (220, 200);
    }
    let long_name = name.chars().count() > 14;
    match state {
        StateDef::Choice(_) => (if long_name { 152 } else { 136 }, 68),
        StateDef::Fail(_) | StateDef::Succeed(_) => (if long_name { 168 } else { 156 }, 72),
        StateDef::WaitForApproval(_) => (156, 72),
        StateDef::Task(_) | StateDef::Pass(_) => (if long_name { 164 } else { 152 }, 72),
    }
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

fn assign_grid_cells(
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

#[allow(clippy::too_many_lines)]
pub(super) fn build_graph(
    def: &WorkflowDef,
    history: &[(&str, TaskStatus)],
    mode: RenderMode,
) -> GraphLayout {
    if def.states.is_empty() {
        return GraphLayout::empty();
    }

    let mut activity: BTreeMap<&str, (usize, TaskStatus)> = BTreeMap::new();
    for &(name, status) in history {
        let entry = activity.entry(name).or_insert((0, status));
        entry.0 += 1;
        entry.1 = status;
    }

    let mut edge_traversals: HashMap<(&str, &str), usize> = HashMap::new();
    for pair in history.windows(2) {
        if let [(from, _), (to, _)] = pair {
            *edge_traversals.entry((*from, *to)).or_insert(0) += 1;
        }
    }

    let active_edge: Option<(&str, &str, &'static str)> =
        history.last().and_then(|&(to, status)| {
            let active_class = match status {
                TaskStatus::Running => Some("is-active-running"),
                TaskStatus::WaitingApproval | TaskStatus::RetryScheduled => {
                    Some("is-active-waiting")
                }
                TaskStatus::Blocked
                | TaskStatus::Ready
                | TaskStatus::Succeeded
                | TaskStatus::Failed
                | TaskStatus::OutcomeUnknown
                | TaskStatus::Cancelled => None,
            }?;
            let prev = history
                .len()
                .checked_sub(2)
                .and_then(|idx| history.get(idx))?;
            Some((prev.0, to, active_class))
        });

    let mut raw_edges = extract_raw_edges(def);
    let dfs_order = mark_back_edges(def, &mut raw_edges);
    let GridAssignment {
        ordered_names,
        grid_pos,
        occupied,
    } = assign_grid_cells(def, &raw_edges, &dfs_order);

    let mut stage_dims: HashMap<&str, (i32, i32, bool)> = HashMap::new();
    for name in &ordered_names {
        let Some(state) = def.states.get(name) else {
            continue;
        };
        let expanded = match mode {
            RenderMode::Preview => false,
            RenderMode::Live => {
                let is_expandable =
                    matches!(state, StateDef::Task(_) | StateDef::WaitForApproval(_));
                let is_active_status = activity.get(name.as_str()).is_some_and(|&(_, status)| {
                    matches!(
                        status,
                        TaskStatus::Running
                            | TaskStatus::WaitingApproval
                            | TaskStatus::RetryScheduled
                    )
                });
                is_expandable && is_active_status
            }
        };
        let (w, h) = node_dimensions(name, state, expanded);
        stage_dims.insert(name.as_str(), (w, h, expanded));
    }

    let num_cols = grid_pos.values().map(|&(c, _)| c + 1).max().unwrap_or(1);
    let num_rows = grid_pos.values().map(|&(_, r)| r + 1).max().unwrap_or(1);
    let mut col_widths = vec![136_i32; num_cols];
    let mut row_heights = vec![72_i32; num_rows];
    for (name, &(c, r)) in &grid_pos {
        if let Some(&(w, h, _)) = stage_dims.get(name.as_str()) {
            if let Some(cw) = col_widths.get_mut(c) {
                *cw = (*cw).max(w);
            }
            if let Some(rh) = row_heights.get_mut(r) {
                *rh = (*rh).max(h);
            }
        }
    }

    let (pad_x, pad_top, col_gap, row_gap) = (24_i32, 20_i32, 52_i32, 64_i32);
    let mut col_x = Vec::with_capacity(num_cols);
    let mut cursor_x = pad_x;
    for &cw in &col_widths {
        col_x.push(cursor_x);
        cursor_x = cursor_x.saturating_add(cw).saturating_add(col_gap);
    }
    let canvas_width = cursor_x.saturating_sub(col_gap).saturating_add(pad_x);

    let mut row_y = Vec::with_capacity(num_rows);
    let mut cursor_y = pad_top;
    for &rh in &row_heights {
        row_y.push(cursor_y);
        cursor_y = cursor_y.saturating_add(rh).saturating_add(row_gap);
    }
    let base_bottom = cursor_y.saturating_sub(row_gap);

    let mut node_rects: HashMap<&str, NodeRect> = HashMap::new();
    let mut stages = Vec::with_capacity(ordered_names.len());
    for name in &ordered_names {
        let Some(state) = def.states.get(name) else {
            continue;
        };
        let &(col, row) = grid_pos.get(name).unwrap_or(&(0, 0));
        let &(width, height, expanded) = stage_dims.get(name.as_str()).unwrap_or(&(152, 72, false));
        let cx_start = col_x.get(col).copied().unwrap_or(pad_x);
        let col_w = col_widths.get(col).copied().unwrap_or(width);
        let ry_start = row_y.get(row).copied().unwrap_or(pad_top);
        let row_h = row_heights.get(row).copied().unwrap_or(height);

        let pos_x = cx_start + (col_w - width) / 2;
        let pos_y = ry_start + (row_h - height) / 2;
        let rect = NodeRect {
            x: pos_x,
            y: pos_y,
            w: width,
            h: height,
            col,
            row,
        };
        node_rects.insert(name.as_str(), rect);

        let (visits, status) = match mode {
            RenderMode::Preview => (0, Status::new("preview", "Ready")),
            RenderMode::Live => match activity.get(name.as_str()) {
                Some(&(count, latest)) => (count, Status::task(latest)),
                None => (0, Status::new("pending", "Not run")),
            },
        };

        stages.push(Stage {
            name: name.clone(),
            kind: state_kind_str(state),
            icon: icon(name, state),
            sublabel: state_sublabel(state),
            status,
            visits,
            is_start: *name == def.start_at,
            is_terminal: state.is_terminal(),
            expanded,
            x: pos_x,
            y: pos_y,
            width,
            height,
            events: Vec::new(),
            events_total: 0,
        });
    }

    let mut bottom_channel_count: i32 = 0;
    let mut max_edge_y = base_bottom;
    let mut graph_edges = Vec::with_capacity(raw_edges.len());

    for edge in &raw_edges {
        let (Some(&a), Some(&b)) = (
            node_rects.get(edge.from.as_str()),
            node_rects.get(edge.to.as_str()),
        ) else {
            continue;
        };
        let is_catch = edge.kind == RawEdgeKind::Catch;
        let traversals = edge_traversals
            .get(&(edge.from.as_str(), edge.to.as_str()))
            .copied()
            .unwrap_or(0);

        let (state_class, marker_id, active_glow_class, anim_period_ms) = match mode {
            RenderMode::Preview => {
                if is_catch {
                    ("is-preview", "arrPreviewCatch", "", 0)
                } else {
                    ("is-preview", "arrPreview", "", 0)
                }
            }
            RenderMode::Live => {
                if let Some((af, at, active_cls)) = active_edge
                    && af == edge.from
                    && at == edge.to
                {
                    if active_cls == "is-active-running" {
                        (
                            "is-active-running",
                            "arrActiveRun",
                            "is-active-running-glow",
                            700,
                        )
                    } else {
                        (
                            "is-active-waiting",
                            "arrActiveWait",
                            "is-active-waiting-glow",
                            900,
                        )
                    }
                } else if traversals > 0 {
                    if is_catch {
                        ("is-traversed", "arrCatchTraversed", "", 0)
                    } else {
                        ("is-traversed", "arrTraversed", "", 0)
                    }
                } else if is_catch {
                    ("is-untaken", "arrCatchUntaken", "", 0)
                } else {
                    ("is-untaken", "arrUntaken", "", 0)
                }
            }
        };

        let RoutedEdge {
            path_d,
            label_x,
            label_y,
            used_bottom_y,
        } = route_edge(
            a,
            b,
            edge.is_back,
            &occupied,
            base_bottom,
            &mut bottom_channel_count,
        );
        max_edge_y = max_edge_y.max(used_bottom_y);

        let label = if edge.is_back && edge.label.is_empty() {
            "↺".to_owned()
        } else if edge.is_back {
            format!("↺ {}", edge.label)
        } else {
            edge.label.clone()
        };

        graph_edges.push(GraphEdge {
            from: edge.from.clone(),
            to: edge.to.clone(),
            label,
            tooltip: edge.tooltip.clone(),
            is_back: edge.is_back,
            is_catch,
            traversals,
            state_class,
            marker_id,
            path_d,
            label_x,
            label_y,
            active_glow_class,
            anim_period_ms,
        });
    }

    graph_edges.sort_by_key(|e| match e.state_class {
        "is-untaken" => 0_u8,
        "is-traversed" => 2,
        "is-active-waiting" => 3,
        "is-active-running" => 4,
        _ => 1,
    });

    GraphLayout {
        stages,
        edges: graph_edges,
        canvas_width,
        canvas_height: max_edge_y.saturating_add(24),
    }
}
