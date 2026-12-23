  const edgesOf = def => {
    const out = [];
    for (const [from, st] of Object.entries(def.states || {})) {
      if (st.next) out.push({ from, to: st.next, label: 'next', del: () => delete st.next });
      if (st.on_approve) out.push({ from, to: st.on_approve, label: 'approve', del: () => { st.on_approve = ''; } });
      if (st.on_reject) out.push({ from, to: st.on_reject, label: 'reject', del: () => { st.on_reject = ''; } });
      (st.choices || []).forEach((c, i) => { if (c.next) out.push({ from, to: c.next, label: `choice #${i + 1}`, del: () => { c.next = ''; } }); });
      if (st.default) out.push({ from, to: st.default, label: 'default', del: () => delete st.default });
      (st.catch || []).forEach(c => { if (c.next) out.push({ from, to: c.next, label: 'catch', del: () => { c.next = ''; } }); });
    }
    return out;
  };

  function autoLayout(record = true) {
    const names = Object.keys(S.def.states || {});
    if (!names.length) return;
    const adj = new Map(names.map(n => [n, []])), rank = new Map(), cols = new Map();
    for (const e of edgesOf(S.def)) if (adj.has(e.from) && adj.has(e.to)) adj.get(e.from).push(e.to);
    for (const s of [S.def.start_at, ...names].filter(n => n && adj.has(n))) {
      if (rank.has(s)) continue;
      rank.set(s, 0); const q = [s];
      while (q.length) { const u = q.shift(), r = rank.get(u); for (const v of adj.get(u)) if (!rank.has(v)) { rank.set(v, r + 1); q.push(v); } }
    }
    for (const [n, r] of rank) { if (!cols.has(r)) cols.set(r, []); cols.get(r).push(n); }
    const nodes = {}; for (const [r, list] of cols) list.forEach((n, i) => { nodes[n] = { x: r * 260, y: i * 130 }; });
    const apply = () => { S.layout.nodes = nodes; S.layout.viewport = { x: 40, y: 40, zoom: 1 }; };
    if (record) markLayout(apply); else apply();
  }
  if (!Object.keys(S.layout.nodes).length && Object.keys(S.def.states || {}).length) autoLayout(false);

  function wireEdge(from, to) {
    const st = S.def.states[from]; if (!from || !to || from === to || !st || st.type === 'succeed' || st.type === 'fail') return;
    markVisual(() => {
      if (st.type === 'task' || st.type === 'pass') { st.next = to; delete st.end; }
      else if (st.type === 'wait_for_approval') { if (!st.on_approve) st.on_approve = to; else st.on_reject = to; }
      else if (st.type === 'choice') st.default = to;
    });
  }

  const stage = $('wfeStage'), edgesSvg = $('wfeEdges'), nodesDiv = $('wfeNodes'), canvas = $('wfeCanvas');
  const toWorld = (cx, cy) => { const r = canvas.getBoundingClientRect(), vp = S.layout.viewport; return { x: (cx - r.left - vp.x) / vp.zoom, y: (cy - r.top - vp.y) / vp.zoom }; };
  const bezier = (x1, y1, x2, y2) => { const dx = Math.max(50, Math.abs(x2 - x1) * 0.5); return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`; };

  function renderCanvas() {
    const vp = S.layout.viewport; stage.style.transform = `translate(${vp.x}px, ${vp.y}px) scale(${vp.zoom})`;
    edgesSvg.replaceChildren();
    const defs = svg('defs'), mk = svg('marker', { id: 'arrow', markerWidth: 8, markerHeight: 8, refX: 7, refY: 3, orient: 'auto' });
    mk.append(svg('path', { d: 'M0,0 L0,6 L7,3 z', fill: 'var(--ink-muted)' })); defs.append(mk); edgesSvg.append(defs);
    for (const e of edgesOf(S.def)) {
      const a = S.layout.nodes[e.from], b = S.layout.nodes[e.to]; if (!a || !b) continue;
      const x1 = a.x + 200, y1 = a.y + 34, x2 = b.x, y2 = b.y + 34;
      const p = svg('path', { class: 'edge', d: bezier(x1, y1, x2, y2), 'marker-end': 'url(#arrow)' });
      p.addEventListener('click', ev => { ev.stopPropagation(); markVisual(e.del); });
      const tip = svg('title'); tip.textContent = `${e.from} → ${e.to} (${e.label}) — click to remove`; p.append(tip);
      const t = svg('text', { x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 6, 'text-anchor': 'middle' }); t.textContent = e.label;
      edgesSvg.append(p, t);
    }
    if (draftWire) edgesSvg.append(svg('path', { class: 'edge draft', d: bezier(draftWire.x1, draftWire.y1, draftWire.x2, draftWire.y2) }));
    nodesDiv.replaceChildren();
    for (const [name, st] of Object.entries(S.def.states || {})) {
      const pos = S.layout.nodes[name] ||= { x: 20, y: 20 };
      const sub = st.type === 'task' ? (st.action?.kind || 'task') : st.type === 'fail' ? st.error_code : st.type;
      const card = el('div', {
        class: `wfe-node${S.selected === name ? ' selected' : ''}${S.validErr?.includes(`\`${name}\``) ? ' invalid' : ''}`,
        'data-kind': st.type, 'data-name': name, style: `left:${pos.x}px;top:${pos.y}px`,
      },
        el('div', { class: 'wfe-node-head' }, el('span', { text: `${ICONS[st.type] || '•'} ${name}` }), S.def.start_at === name ? el('span', { class: 'wfe-badge', text: 'START' }) : null),
        el('div', { class: 'wfe-node-sub', text: sub || '' }),
        el('div', { class: 'wfe-port in', title: 'Drop edge here' }), el('div', { class: 'wfe-port out', title: 'Drag to connect' }),
      );
      card.addEventListener('pointerdown', ev => {
        ev.stopPropagation();
        if (ev.target.classList.contains('out')) { draftWire = { from: name, x1: pos.x + 200, y1: pos.y + 34, x2: pos.x + 200, y2: pos.y + 34 }; return; }
        S.selected = name; renderInspector();
        for (const n of nodesDiv.children) n.classList.toggle('selected', n.dataset.name === name);
        const start = toWorld(ev.clientX, ev.clientY), orig = { ...pos }; let moved = false;
        const mv = e => {
          const cur = toWorld(e.clientX, e.clientY);
          if (!moved && (Math.abs(cur.x - start.x) > 3 || Math.abs(cur.y - start.y) > 3)) { push(); moved = true; }
          if (moved) { S.layout.nodes[name] = { x: Math.round(orig.x + cur.x - start.x), y: Math.round(orig.y + cur.y - start.y) }; renderCanvas(); }
        };
        const up = () => { window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up); if (moved) { S.layoutDirty = true; S.idemKey = null; saveDraft(); renderBanners(); } };
        window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up);
      });
      nodesDiv.append(card);
    }
  }

  canvas.addEventListener('pointerdown', ev => {
    if (ev.target.closest('.wfe-node')) return;
    const sx = ev.clientX, sy = ev.clientY, ox = S.layout.viewport.x, oy = S.layout.viewport.y;
    const mv = e => { S.layout.viewport.x = ox + e.clientX - sx; S.layout.viewport.y = oy + e.clientY - sy; renderCanvas(); };
    const up = () => { window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up); };
    window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up);
  });
  window.addEventListener('pointermove', e => { if (!draftWire) return; Object.assign(draftWire, { x2: toWorld(e.clientX, e.clientY).x, y2: toWorld(e.clientX, e.clientY).y }); renderCanvas(); });
  window.addEventListener('pointerup', e => {
    if (!draftWire) return; const from = draftWire.from; draftWire = null;
    const target = document.elementFromPoint(e.clientX, e.clientY)?.closest('.wfe-node')?.dataset.name;
    if (target) wireEdge(from, target); else renderCanvas();
  });
  canvas.addEventListener('wheel', e => { e.preventDefault(); S.layout.viewport.zoom = Math.max(0.2, Math.min(3, +(S.layout.viewport.zoom * (e.deltaY < 0 ? 1.1 : 0.9)).toFixed(2))); renderCanvas(); }, { passive: false });

  $('btnAdd').addEventListener('click', () => {
    let i = 1, n = `State${i}`; while (S.def.states[n]) n = `State${++i}`;
    const kind = $('addKind').value;
    markVisual(() => {
      S.def.states[n] = defaultState(kind);
      if (kind === 'task' && S.def.default_max_output_bytes == null) {
        S.def.default_max_output_bytes = 4194304;
        if ($('wfMaxOut')) $('wfMaxOut').value = '4194304';
      }
      if (!S.def.start_at) S.def.start_at = n;
      S.layout.nodes[n] = { x: Object.keys(S.def.states).length * 40, y: 60 };
      S.selected = n;
    });
  });
  $('btnLayout').addEventListener('click', () => autoLayout(true));
