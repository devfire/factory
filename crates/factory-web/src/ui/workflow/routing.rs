use std::collections::BTreeSet;

#[derive(Clone, Copy)]
pub(super) struct NodeRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub col: usize,
    pub row: usize,
}

impl NodeRect {
    pub(super) const fn right(self) -> i32 {
        self.x + self.w
    }
    pub(super) const fn bottom(self) -> i32 {
        self.y + self.h
    }
    pub(super) const fn cx(self) -> i32 {
        self.x + self.w / 2
    }
    pub(super) const fn cy(self) -> i32 {
        self.y + self.h / 2
    }
}

pub(super) struct RoutedEdge {
    pub path_d: String,
    pub label_x: i32,
    pub label_y: i32,
    pub used_bottom_y: i32,
}

fn route_back_edge(
    a: NodeRect,
    b: NodeRect,
    occupied: &BTreeSet<(usize, usize)>,
    base_bottom: i32,
    bottom_channel_count: &mut i32,
) -> RoutedEdge {
    if a.row > b.row && a.col > b.col {
        if a.col == b.col + 1 && !occupied.contains(&(b.col, a.row)) {
            let (x1, y1, x2, y2) = (a.x, a.cy(), b.cx(), b.bottom());
            return RoutedEdge {
                path_d: format!(
                    "M {x1} {y1} C {} {y1}, {x2} {}, {x2} {y2}",
                    x2 + 24,
                    y1 - 36
                ),
                label_x: i32::midpoint(x1, x2) - 14,
                label_y: y1 - 24,
                used_bottom_y: y1,
            };
        }
        if a.col == b.col + 1 && occupied.contains(&(b.col, a.row)) {
            let (x1, y1, x2) = (a.cx(), a.y, b.right());
            let y2 = (b.bottom() - 26).max(b.cy());
            return RoutedEdge {
                path_d: format!(
                    "M {x1} {y1} C {x1} {}, {}, {y2}, {x2} {y2}",
                    y2 + 28,
                    x2 + 44
                ),
                label_x: i32::midpoint(x1, x2) + 12,
                label_y: i32::midpoint(y1, y2) - 4,
                used_bottom_y: a.bottom(),
            };
        }
    }
    let channel_y = base_bottom + 36 + *bottom_channel_count * 26;
    *bottom_channel_count += 1;
    let (x1, y1, x2, y2) = (a.cx(), a.bottom(), b.cx(), b.bottom());
    RoutedEdge {
        path_d: format!("M {x1} {y1} C {x1} {channel_y}, {x2} {channel_y}, {x2} {y2}"),
        label_x: i32::midpoint(x1, x2),
        label_y: channel_y - 6,
        used_bottom_y: channel_y + 10,
    }
}

pub(super) fn route_edge(
    a: NodeRect,
    b: NodeRect,
    is_back: bool,
    occupied: &BTreeSet<(usize, usize)>,
    base_bottom: i32,
    bottom_channel_count: &mut i32,
) -> RoutedEdge {
    if is_back {
        return route_back_edge(a, b, occupied, base_bottom, bottom_channel_count);
    }

    if a.row == b.row && b.col == a.col + 1 {
        let (x1, y1, x2, y2) = (a.right(), a.cy(), b.x, b.cy());
        let mx = i32::midpoint(x1, x2);
        let path_d = if y1 == y2 {
            format!("M {x1} {y1} L {x2} {y2}")
        } else {
            format!("M {x1} {y1} C {mx} {y1}, {mx} {y2}, {x2} {y2}")
        };
        return RoutedEdge {
            path_d,
            label_x: mx,
            label_y: i32::midpoint(y1, y2) - 16,
            used_bottom_y: a.bottom().max(b.bottom()),
        };
    }

    if a.col == b.col && b.row > a.row {
        let (x1, y1, x2, y2) = (a.cx(), a.bottom(), b.cx(), b.y);
        return RoutedEdge {
            path_d: format!("M {x1} {y1} L {x2} {y2}"),
            label_x: i32::midpoint(x1, x2),
            label_y: i32::midpoint(y1, y2),
            used_bottom_y: b.bottom(),
        };
    }

    if b.col < a.col && b.row > a.row {
        let (x1, y1, x2, y2) = (a.x + 34, a.bottom(), b.right(), b.cy());
        return RoutedEdge {
            path_d: format!(
                "M {x1} {y1} C {x1} {}, {}, {y2}, {x2} {y2}",
                y1 + 48,
                x2 + 40
            ),
            label_x: i32::midpoint(x1, x2) + 10,
            label_y: i32::midpoint(y1, y2) + 6,
            used_bottom_y: b.bottom(),
        };
    }

    if b.row > a.row && b.col > a.col {
        if a.row == 0 && b.col == a.col + 1 {
            let (x1, y1, x2, y2) = (a.right() - 22, a.bottom() - 4, b.x + 36, b.y);
            return RoutedEdge {
                path_d: format!(
                    "M {x1} {y1} C {}, {}, {}, {}, {x2} {y2}",
                    x1 + 36,
                    y1 + 34,
                    x2 - 22,
                    y2 - 36
                ),
                label_x: i32::midpoint(x1, x2) + 12,
                label_y: i32::midpoint(y1, y2) - 8,
                used_bottom_y: b.bottom(),
            };
        }
        let (x1, y1, x2, y2) = (a.cx(), a.bottom(), b.x, b.cy());
        let mx = i32::midpoint(x1, x2);
        return RoutedEdge {
            path_d: format!("M {x1} {y1} C {x1} {y2}, {mx}, {y2}, {x2} {y2}"),
            label_x: mx,
            label_y: y2,
            used_bottom_y: b.bottom(),
        };
    }

    let (x1, y1, x2, y2) = (a.right(), a.cy(), b.x, b.cy());
    let dx = ((x2 - x1).abs() / 2).max(40);
    RoutedEdge {
        path_d: format!(
            "M {x1} {y1} C {} {y1}, {} {y2}, {x2} {y2}",
            x1 + dx,
            x2 - dx
        ),
        label_x: i32::midpoint(x1, x2),
        label_y: i32::midpoint(y1, y2) - 14,
        used_bottom_y: a.bottom().max(b.bottom()),
    }
}
