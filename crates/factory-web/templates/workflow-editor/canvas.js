  const cards = new Map(); // state name -> rendered card
  // World rectangle of a state's card; estimated while it is not on screen.
  function cardRect(name) {
    const card = cards.get(name), pos = S.layout.nodes[name];
    return { x: pos.x, y: pos.y, w: card?.offsetWidth || CARD_W, h: card?.offsetHeight || estimateHeight(S.def.states[name]) };
  }

  // First spot, scanning the visible area row by row and then downwards, where
  // a card of height `h` keeps its distance from every placed card.
  function freeSpot(h) {
    const taken = Object.keys(S.def.states || {}).filter(n => S.layout.nodes[n]).map(cardRect);
    const r = canvas.getBoundingClientRect();
    const origin = r.width ? toWorld(r.left + 24, r.top + 24) : { x: 40, y: 40 };
    const reach = Math.max(0, (r.width - 48) / S.layout.viewport.zoom - CARD_W);
    const ox = Math.round(origin.x), oy = Math.round(origin.y);
    for (let y = oy; ; y += 40) {
      for (let x = ox; x <= ox + reach; x += 40) {
        const spot = { x, y, w: CARD_W, h };
        if (!taken.some(t => overlaps(spot, t, 48))) return { x, y };
      }
    }
  }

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
    const nodes = {};
    for (const [r, list] of cols) {
      let y = 0;
      for (const n of list) { nodes[n] = { x: r * 300, y }; y += estimateHeight(S.def.states[n]) + 60; }
    }
    const apply = () => { S.layout.nodes = nodes; fitView(); };
    if (record) markLayout(apply); else apply();
  }
  if (!Object.keys(S.layout.nodes).length) autoLayout(false);

  function wireSlot(from, key, to) {
    const st = S.def.states[from];
    const slot = st && from !== to && slotsOf(st).find(s => s.key === key);
    if (!slot || slot.to === to) { renderCanvas(); return; }
    markVisual(() => { slot.set(to); });
  }
  function selectEdge(id) {
    S.selEdge = id; S.selected = null;
    canvas.focus({ preventScroll: true }); renderEdges(); markSelected(); renderInspector();
  }
  function deleteEdge(edge) { S.selEdge = null; markVisual(edge.del); }
  const markSelected = () => { for (const [n, card] of cards) card.classList.toggle('selected', S.selected === n); };
  function selectState(name) {
    if (S.selected === name && !S.selEdge) return;
    S.selected = name; S.selEdge = null;
    markSelected(); renderEdges(); renderInspector();
  }

  // World point where a wire meets a port of a state's card: the right rim of an
  // output, the left rim of the input. `side` is +1 or -1 accordingly; a card
  // that is not on screen answers with the middle of that side.
  function portPoint(name, selector, side) {
    const card = cards.get(name), port = card.querySelector(selector), rect = cardRect(name);
    if (!card.offsetHeight || !port) return { x: rect.x + (side > 0 ? rect.w : 0), y: rect.y + rect.h / 2 };
    // A port is centred on its `top` by a transform, which offsets ignore.
    let x = port.offsetWidth * (1 + side) / 2, y = 0;
    for (let n = port; n !== card; n = n.offsetParent) { x += n.offsetLeft; y += n.offsetTop; }
    return { x: rect.x + card.clientLeft + x, y: rect.y + card.clientTop + y };
  }

  function renderEdges() {
    edgesSvg.replaceChildren();
    const defs = svg('defs');
    for (const [id, fill] of [['arrow', 'var(--ink-muted)'], ['arrow-selected', 'var(--cobalt)']]) {
      const mk = svg('marker', { id, markerWidth: 8, markerHeight: 8, refX: 7, refY: 3, orient: 'auto' });
      mk.append(svg('path', { d: 'M0,0 L0,6 L7,3 z', fill })); defs.append(mk);
    }
    edgesSvg.append(defs);
    const edges = edgesOf(S.def).filter(e => cards.has(e.from) && cards.has(e.to));
    const pairs = new Map();
    for (const e of edges) {
      const pair = [e.from, e.to].sort().join('\n');
      if (!pairs.has(pair)) pairs.set(pair, []);
      pairs.get(pair).push(e);
    }
    const rects = new Map([...cards.keys()].map(n => [n, cardRect(n)]));
    const lanes = [];
    let tools = null;
    for (const group of pairs.values()) group.forEach((e, i) => {
      const others = [...rects].filter(([n]) => n !== e.from && n !== e.to).map(([, r]) => r);
      const route = routeWire(portPoint(e.from, `[data-slot="${e.slot}"]`, 1), portPoint(e.to, '.wfe-port.in', -1),
        rects.get(e.from), rects.get(e.to), others, lanes, i - (group.length - 1) / 2);
      const selected = S.selEdge === e.id, data = { 'data-from': e.from, 'data-to': e.to, 'data-slot': e.slot };
      const wire = svg('g', { class: `wfe-wire${selected ? ' selected' : ''}` });
      const tip = svg('title'); tip.textContent = `${e.from} → ${e.to} (${e.label}) — click to select`;
      const label = svg('text', { x: route.lx, y: route.ly, 'text-anchor': 'middle', ...data }); label.textContent = e.label;
      wire.append(tip,
        svg('path', { class: 'edge', d: route.d, 'marker-end': `url(#${selected ? 'arrow-selected' : 'arrow'})`, ...data }),
        svg('path', { class: 'edge-hit', d: route.d, ...data }), label);
      wire.addEventListener('click', () => selectEdge(e.id));
      edgesSvg.append(wire);
      if (selected) {
        tools = svg('g', { class: 'wfe-wire-delete', transform: `translate(${route.lx},${route.ly + 16})` });
        const cross = svg('text', { 'text-anchor': 'middle', y: 4 }); cross.textContent = '✕';
        const title = svg('title'); title.textContent = 'Delete connection';
        tools.append(title, svg('circle', { r: 9 }), cross);
        tools.addEventListener('click', () => deleteEdge(e));
      }
    });
    const draft = draftWire || linkMenu?.wire;
    if (draft) {
      const { x1, y1, x2, y2 } = draft, dx = Math.max(40, Math.abs(x2 - x1) / 2);
      edgesSvg.append(svg('path', { class: 'edge draft', d: `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}` }));
    }
    if (tools) edgesSvg.append(tools);
  }

  function renderCanvas() {
    applyViewport();
    const focused = nodesDiv.contains(document.activeElement) ? document.activeElement.dataset.name : null;
    cards.clear(); nodesDiv.replaceChildren();
    for (const [name, st] of Object.entries(S.def.states || {})) {
      const pos = S.layout.nodes[name] ||= freeSpot(estimateHeight(st));
      const sub = st.type === 'task' ? (st.action?.kind || 'task') : st.type === 'fail' ? st.error_code : st.type;
      const card = el('div', {
        class: `wfe-node${S.selected === name ? ' selected' : ''}${S.validErr?.includes(`\`${name}\``) ? ' invalid' : ''}`,
        'data-kind': st.type, 'data-name': name, style: `left:${pos.x}px;top:${pos.y}px`,
        tabindex: 0, role: 'group', 'aria-label': `${st.type} state ${name}`,
      },
        el('div', { class: 'wfe-node-head' }, el('span', { text: `${ICONS[st.type] || '•'} ${name}` }), S.def.start_at === name ? el('span', { class: 'wfe-badge', text: 'START' }) : null),
        el('div', { class: 'wfe-node-sub', text: sub || '' }),
        ...slotsOf(st).map(s => el('div', { class: `wfe-slot${s.to ? '' : ' open'}` }, el('span', { text: s.label }),
          el('div', { class: 'wfe-port out', 'data-slot': s.key, title: `Drag to connect: ${s.label}` }))),
        el('div', { class: 'wfe-port in', title: 'Drop edge here' }),
      );
      card.addEventListener('focus', () => selectState(name));
      card.addEventListener('pointerdown', ev => {
        ev.stopPropagation();
        if (ev.target.classList.contains('out')) {
          ev.preventDefault();
          const r = ev.target.getBoundingClientRect(), at = toWorld(r.left + r.width / 2, r.top + r.height / 2);
          draftWire = { from: name, slot: ev.target.dataset.slot, x1: at.x, y1: at.y, x2: at.x, y2: at.y };
          return;
        }
        selectState(name);
        const start = toWorld(ev.clientX, ev.clientY), orig = { ...S.layout.nodes[name] }; let moved = false;
        const mv = e => {
          const cur = toWorld(e.clientX, e.clientY);
          if (!moved && (Math.abs(cur.x - start.x) > 3 || Math.abs(cur.y - start.y) > 3)) { push(); moved = true; }
          if (!moved) return;
          const next = S.layout.nodes[name] = { x: Math.round(orig.x + cur.x - start.x), y: Math.round(orig.y + cur.y - start.y) };
          // renderCanvas() during a drag (e.g. syncAstToYaml, or selectState
          // committing an inspector field) replaces every card, so look the
          // card up by name instead of writing to the detached one (#487).
          const live = cards.get(name);
          if (live) { live.style.left = `${next.x}px`; live.style.top = `${next.y}px`; }
          renderEdges();
        };
        const up = () => { window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up); window.removeEventListener('pointercancel', up); if (moved) { S.layoutDirty = true; S.idemKey = null; saveDraft(); renderCanvas(); renderBanners(); } };
        window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up); window.addEventListener('pointercancel', up);
      });
      cards.set(name, card); nodesDiv.append(card);
    }
    renderEdges();
    if (focused) cards.get(focused)?.focus({ preventScroll: true });
  }

  // Asks where a wire dropped on empty canvas should go. Offers every state the
  // slot can newly point at: not its own, not the one it already points at.
  function openLinkMenu(wire, clientX, clientY) {
    const { from, slot } = wire;
    const current = slotsOf(S.def.states[from]).find(s => s.key === slot);
    const targets = Object.keys(S.def.states).filter(n => n !== from && n !== current.to);
    const choose = to => { closeLinkMenu(); wireSlot(from, slot, to); canvas.focus({ preventScroll: true }); };
    const cancel = () => { closeLinkMenu(); canvas.focus({ preventScroll: true }); };
    const item = (text, onClick, data) => el('button', { type: 'button', text, onClick, 'data-target': data });
    const title = `Connect ${from} (${current.label}) to`;
    const menu = el('div', { class: 'wfe-link-menu', role: 'dialog', 'aria-label': title, tabindex: -1 },
      el('strong', { text: title }),
      ...targets.map(n => item(`${ICONS[S.def.states[n].type] || '•'} ${n}`, () => choose(n), n)),
      targets.length ? null : el('p', { text: 'No other state to connect to. Add a state first.' }),
      item('Cancel', cancel));
    menu.addEventListener('keydown', e => { e.stopPropagation(); if (e.key === 'Escape') { e.preventDefault(); cancel(); } });
    menu.addEventListener('focusout', e => { if (!menu.contains(e.relatedTarget)) closeLinkMenu(); });
    linkMenu = { node: menu, wire };
    canvas.append(menu);
    const r = canvas.getBoundingClientRect();
    menu.style.left = `${Math.max(4, Math.min(clientX - r.left, r.width - menu.offsetWidth - 4))}px`;
    menu.style.top = `${Math.max(4, Math.min(clientY - r.top, r.height - menu.offsetHeight - 4))}px`;
    menu.querySelector('button').focus({ preventScroll: true });
    renderEdges();
  }
  function closeLinkMenu() {
    if (!linkMenu) return;
    const { node } = linkMenu;
    linkMenu = null; // first: removing a focused node fires focusout
    node.remove(); renderEdges();
  }
  window.addEventListener('pointerdown', e => { if (linkMenu && !linkMenu.node.contains(e.target)) closeLinkMenu(); }, true);

  canvas.addEventListener('pointerdown', ev => {
    if (ev.target.closest('.wfe-link-menu,.wfe-node,.wfe-zoom,.wfe-wire,.wfe-wire-delete')) return;
    if (S.selEdge) { S.selEdge = null; renderEdges(); }
    const sx = ev.clientX, sy = ev.clientY, ox = S.layout.viewport.x, oy = S.layout.viewport.y;
    const mv = e => { S.layout.viewport.x = ox + e.clientX - sx; S.layout.viewport.y = oy + e.clientY - sy; applyViewport(); };
    const up = () => { window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up); window.removeEventListener('pointercancel', up); };
    window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up); window.addEventListener('pointercancel', up);
  });
  window.addEventListener('pointercancel', () => { if (!draftWire) return; draftWire = null; renderEdges(); });
  window.addEventListener('pointermove', e => {
    if (!draftWire) return;
    const at = toWorld(e.clientX, e.clientY);
    Object.assign(draftWire, { x2: at.x, y2: at.y }); renderEdges();
  });
  window.addEventListener('pointerup', e => {
    if (!draftWire) return; const wire = draftWire; draftWire = null;
    const target = document.elementsFromPoint(e.clientX, e.clientY).map(n => n.closest('.wfe-node')).find(Boolean)?.dataset.name;
    if (target) { wireSlot(wire.from, wire.slot, target); return; }
    const over = document.elementFromPoint(e.clientX, e.clientY);
    if (canvas.contains(over) && !over.closest('.wfe-zoom')) openLinkMenu(wire, e.clientX, e.clientY);
    else renderEdges();
  });

  $('btnAdd').addEventListener('click', () => {
    let i = 1, n = `State${i}`; while (S.def.states[n]) n = `State${++i}`;
    const kind = $('addKind').value;
    markVisual(() => {
      const st = defaultState(kind), spot = freeSpot(estimateHeight(st));
      S.def.states[n] = st;
      if (kind === 'task' && S.def.default_max_output_bytes == null) {
        S.def.default_max_output_bytes = 4194304;
        if ($('wfMaxOut')) $('wfMaxOut').value = '4194304';
      }
      if (!S.def.start_at) S.def.start_at = n;
      S.layout.nodes[n] = spot;
      S.selected = n; S.selEdge = null;
    });
    // A full canvas puts the new card below the fold: bring it into view.
    const card = cardRect(n), vp = S.layout.viewport, bottom = vp.y + (card.y + card.h) * vp.zoom;
    if (canvas.clientHeight && bottom > canvas.clientHeight) { vp.y -= bottom - canvas.clientHeight + 24; applyViewport(); }
  });
  $('btnLayout').addEventListener('click', () => autoLayout(true));
