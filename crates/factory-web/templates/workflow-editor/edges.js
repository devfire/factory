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

  // Path from card `a` to card `b`. `index` of `count` wires join the same two
  // cards (either direction), so each gets its own track and label line.
  // `portY` is where the wire's port sits, used when it can leave from there.
  function routeWire(a, b, others, index, count, portY) {
    const spread = index - (count - 1) / 2, off = spread * 18;
    const gapX = Math.max(b.x - (a.x + a.w), a.x - (b.x + b.w)), gapY = Math.max(b.y - (a.y + a.h), a.y - (b.y + b.h));
    const ax = a.x + a.w / 2, bx = b.x + b.w / 2, ay = a.y + a.h / 2, by = b.y + b.h / 2;
    if (gapX >= 40) {
      const forward = bx > ax;
      if (!forward) {
        const span = { x: b.x + b.w, y: Math.min(ay, by) - 20, w: a.x - (b.x + b.w), h: Math.abs(ay - by) + 40 };
        if (others.some(o => overlaps(o, span))) {
          // Back edge with cards in the way: run it in a lane below them.
          const under = others.filter(o => o.x < a.x + a.w && o.x + o.w > b.x);
          const floor = Math.max(a.y + a.h, b.y + b.h, ...under.map(o => o.y + o.h)) + 40;
          const lane = floor + index * 18, x1 = ax + off, x2 = bx + off;
          return { d: `M${x1},${a.y + a.h} C${x1},${lane} ${x1},${lane} ${x1 - 40},${lane} L${x2 + 40},${lane} C${x2},${lane} ${x2},${lane} ${x2},${b.y + b.h}`,
            lx: (ax + bx) / 2, ly: floor - 6 + index * 18 };
        }
      }
      const dir = forward ? 1 : -1, x1 = forward ? a.x + a.w : a.x, x2 = forward ? b.x : b.x + b.w;
      const y1 = (forward && portY) || ay + off, y2 = by + off, dx = Math.max(40, Math.abs(x2 - x1) / 2) * dir;
      return { d: `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`, lx: (x1 + x2) / 2, ly: (ay + by) / 2 - 6 + spread * 16 };
    }
    if (gapY >= 30) {
      const down = by > ay, y1 = down ? a.y + a.h : a.y, y2 = down ? b.y : b.y + b.h;
      const x1 = ax + off, x2 = bx + off, dy = Math.max(20, Math.abs(y2 - y1) / 2) * (down ? 1 : -1);
      return { d: `M${x1},${y1} C${x1},${y1 + dy} ${x2},${y2 - dy} ${x2},${y2}`, lx: (ax + bx) / 2, ly: (y1 + y2) / 2 + 4 + spread * 16 };
    }
    // Touching or overlapping cards: loop over the top of both.
    let x1 = ax, x2 = bx;
    if (Math.abs(x2 - x1) < 80) {
      const mid = (ax + bx) / 2, side = ax <= bx ? 40 : -40;
      x1 = mid - side; x2 = mid + side;
    }
    const top = Math.min(a.y, b.y) - 56, high = top - index * 22;
    return { d: `M${x1},${a.y} C${x1},${high} ${x2},${high} ${x2},${b.y}`, lx: (x1 + x2) / 2, ly: (a.y + b.y) / 8 + top * 0.75 - 4 - index * 16 };
  }
