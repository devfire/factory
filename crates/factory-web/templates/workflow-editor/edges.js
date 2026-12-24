  // Outgoing transition slots of a state, the wires they imply, and the
  // geometry that keeps those wires visible wherever the two cards sit.
  // A slot is one labelled output port; "add" slots create a new rule.
  function slotsOf(st) {
    const single = (key, label, obj, prop, clear) => ({ key, label, to: obj[prop] || '', set: to => { obj[prop] = to; }, clear: clear || (() => { obj[prop] = ''; }) });
    const nextSlot = () => ({ ...single('next', 'next', st, 'next', () => delete st.next), set: to => { st.next = to; delete st.end; } });
    switch (st.type) {
      case 'task': return [
        nextSlot(),
        ...(st.catch || []).map((c, i) => single(`catch:${i}`, `catch #${i + 1}`, c, 'next')),
        { key: 'catch:new', label: '+ catch', to: '', set: to => (st.catch ||= []).push({ error_equals: ['States.ALL'], next: to }) },
      ];
      case 'pass': return [nextSlot()];
      case 'wait_for_approval': return [single('approve', 'approve', st, 'on_approve'), single('reject', 'reject', st, 'on_reject')];
      case 'choice': return [
        ...(st.choices || []).map((c, i) => single(`choice:${i}`, `choice #${i + 1}`, c, 'next')),
        single('default', 'default', st, 'default', () => delete st.default),
        { key: 'choice:new', label: '+ choice', to: '', set: to => (st.choices ||= []).push({ condition: { boolean_equals: { variable: '$.ok', value: true } }, next: to }) },
      ];
      default: return [];
    }
  }
  function edgesOf(def) {
    return Object.entries(def.states || {}).flatMap(([from, st]) => slotsOf(st).filter(s => s.to)
      .map(s => ({ id: `${from}\n${s.key}`, from, to: s.to, slot: s.key, label: s.label, del: s.clear })));
  }

  const CARD_W = 200;
  const estimateHeight = st => 62 + 20 * slotsOf(st || {}).length;
  const overlaps = (a, b, gap = 0) => a.x < b.x + b.w + gap && b.x < a.x + a.w + gap && a.y < b.y + b.h + gap && b.y < a.y + a.h + gap;

  // An orthogonal path through `points` with rounded corners.
  function roundedPath(points) {
    const toward = (p, q, r) => { const d = Math.hypot(q.x - p.x, q.y - p.y), t = d ? Math.min(r, d / 2) / d : 0; return `${p.x + (q.x - p.x) * t},${p.y + (q.y - p.y) * t}`; };
    const last = points[points.length - 1];
    const corners = points.slice(1, -1).map((p, i) => `L${toward(p, points[i], 12)} Q${p.x},${p.y} ${toward(p, points[i + 2], 12)}`);
    return `M${points[0].x},${points[0].y} ${corners.join(' ')} L${last.x},${last.y}`;
  }

  // Path from the output port at `from` on card `a` to the input port at `to`
  // on card `b`. Wires always leave rightwards and arrive from the left, so one
  // whose target is not to the right goes round through a horizontal lane.
  // `lanes` are the lanes already taken; `spread` separates the labels of wires
  // joining the same two cards.
  function routeWire(from, to, a, b, others, lanes, spread) {
    if (to.x - from.x >= 24) {
      const dx = Math.max(40, (to.x - from.x) / 2);
      return { d: `M${from.x},${from.y} C${from.x + dx},${from.y} ${to.x - dx},${to.y} ${to.x},${to.y}`,
        lx: (from.x + to.x) / 2, ly: (a.y + a.h / 2 + b.y + b.h / 2) / 2 - 6 + spread * 16 };
    }
    const out = from.x + 24, into = to.x - 24, left = Math.min(out, into), right = Math.max(out, into);
    const [upper, lower] = a.y <= b.y ? [a, b] : [b, a], gap = lower.y - (upper.y + upper.h);
    // Between the two cards if there is room, otherwise below everything in the way.
    let lane = gap >= 30 ? upper.y + upper.h + gap / 2
      : Math.max(a.y + a.h, b.y + b.h, ...others.filter(o => o.x < right && o.x + o.w > left).map(o => o.y + o.h)) + 30;
    while (lanes.some(l => Math.abs(l.y - lane) < 16 && l.left < right && l.right > left)) lane += 18;
    lanes.push({ y: lane, left, right });
    return { d: roundedPath([from, { x: out, y: from.y }, { x: out, y: lane }, { x: into, y: lane }, { x: into, y: to.y }, to]),
      lx: (out + into) / 2, ly: lane - 6 };
  }
