(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const ICONS = { task: '⚙', wait_for_approval: '✋', choice: '⑂', pass: '→', succeed: '✓', fail: '✕' };
  const OPS = ['string_equals', 'numeric_equals', 'numeric_less_than', 'numeric_greater_than', 'boolean_equals', 'is_present'];
  const $ = id => document.getElementById(id), clone = v => JSON.parse(JSON.stringify(v));
  const el = (tag, a = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(a)) {
      if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'text') n.textContent = v;
      else if (k === 'value') n.value = v;
      else if (k === 'checked') n.checked = Boolean(v);
      else if (v !== false && v != null) n.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of kids) if (c != null) n.append(typeof c === 'string' ? document.createTextNode(c) : c);
    return n;
  };
  const svg = (tag, a = {}) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(a)) n.setAttribute(k, String(v)); return n; };

  const init = JSON.parse($('workflow-initial-data')?.textContent || 'null');
  if (!init) return;
  const draftKey = `factory:wf-draft:${init.workflowId || (init.fromSnapshot ? `snapshot:${init.fromSnapshot}` : 'new')}`, isEdit = init.mode === 'edit';
  let csrf = init.csrfToken || '', draftWire = null, yamlTimer;
  const S = {
    mode: 'visual', yaml: init.yaml || '', def: init.def || { version: '1', name: init.name || '', start_at: '', states: {} },
    layout: init.layout || { nodes: {}, viewport: { x: 40, y: 40, zoom: 1 } }, description: init.description || '',
    selected: null, visualDirty: false, layoutDirty: false, yamlDirty: false, regenNotice: false,
    validErr: '', conflict: '', authExpired: false, statusMsg: '', pendingSave: false, undo: [], redo: [], idemKey: null,
  };
  S.layout.nodes ||= {}; S.layout.viewport ||= { x: 40, y: 40, zoom: 1 };
  const isDirty = () => S.visualDirty || S.layoutDirty || S.yamlDirty;
  const snap = () => ({ def: clone(S.def), layout: clone(S.layout), yaml: S.yaml, visualDirty: S.visualDirty, yamlDirty: S.yamlDirty });
  const saveDraft = () => {
    try {
      sessionStorage.setItem(draftKey, JSON.stringify({
        yaml: S.yaml, def: S.def, layout: S.layout, description: S.description,
        visualDirty: S.visualDirty, layoutDirty: S.layoutDirty, yamlDirty: S.yamlDirty,
        base_revision: init.latestRevision ?? null, base_sha256: init.latestSha256 ?? null,
      }));
      $('btnDiscard').hidden = false;
    } catch (_) {}
  };
  const clearDraft = () => { try { sessionStorage.removeItem(draftKey); } catch (_) {} $('btnDiscard').hidden = true; };

  try {
    const d = JSON.parse(sessionStorage.getItem(draftKey) || 'null');
    if (d) {
      Object.assign(S, { yaml: d.yaml ?? S.yaml, def: d.def ?? S.def, layout: d.layout ?? S.layout, description: d.description ?? S.description,
        visualDirty: Boolean(d.visualDirty), layoutDirty: Boolean(d.layoutDirty), yamlDirty: Boolean(d.yamlDirty) });
      S.regenNotice = S.visualDirty; $('btnDiscard').hidden = false;
      if (isEdit && (d.base_revision !== init.latestRevision || d.base_sha256 !== init.latestSha256)) {
        S.conflict = `Conflict: saved workflow is now at r${init.latestRevision} (draft started from r${d.base_revision ?? '?'}). Review before saving or discard draft.`;
      }
    }
  } catch (_) {}
  window.addEventListener('beforeunload', e => { if (isDirty()) { e.preventDefault(); e.returnValue = ''; } });
  // A stored definition that no longer parses even leniently still opens
  // (YAML tab), but say why the canvas is empty instead of going blank.
  if (init.defError) S.validErr = init.defError;

  const syncUndo = () => { $('btnUndo').disabled = !S.undo.length; $('btnRedo').disabled = !S.redo.length; };
  const push = () => { S.undo.push(snap()); if (S.undo.length > 50) S.undo.shift(); S.redo = []; syncUndo(); };
  const markVisual = fn => { push(); fn(); S.visualDirty = true; S.regenNotice = true; S.idemKey = null; saveDraft(); render(); };
  const markLayout = fn => { push(); fn(); S.layoutDirty = true; S.idemKey = null; saveDraft(); renderCanvas(); renderBanners(); };

  // Layout keys must track the current state names: the server validates
  // layout against the def (unknown node -> 422), so a YAML rename/delete
  // must not leave orphaned positions behind on save.
  function pruneLayout() {
    const states = S.def.states || {};
    for (const k of Object.keys(S.layout.nodes || {})) if (!Object.prototype.hasOwnProperty.call(states, k)) delete S.layout.nodes[k];
    if (S.selected && !Object.prototype.hasOwnProperty.call(states, S.selected)) S.selected = null;
  }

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

  const defaultState = k => ({
    task: { type: 'task', action: { kind: 'command', argv: ['true'] }, end: true },
    wait_for_approval: { type: 'wait_for_approval', prompt: 'Review plan', plan_artifact: 'plan.md', timeout_secs: 86400, on_approve: '', on_reject: '' },
    choice: { type: 'choice', choices: [] }, pass: { type: 'pass', end: true },
    fail: { type: 'fail', error_code: 'FAILED', cause: 'Workflow failed' }, succeed: { type: 'succeed' },
  }[k] || { type: 'succeed' });

  function renameState(oldN, newN) {
    newN = newN.trim(); if (!newN || newN === oldN || S.def.states[newN]) return;
    markVisual(() => {
      const next = {}; for (const [k, v] of Object.entries(S.def.states)) next[k === oldN ? newN : k] = v;
      S.def.states = next; if (S.def.start_at === oldN) S.def.start_at = newN;
      for (const st of Object.values(S.def.states)) {
        for (const f of ['next', 'on_approve', 'on_reject', 'default']) if (st[f] === oldN) st[f] = newN;
        for (const c of [...(st.choices || []), ...(st.catch || [])]) if (c.next === oldN) c.next = newN;
      }
      if (S.layout.nodes[oldN]) { S.layout.nodes[newN] = S.layout.nodes[oldN]; delete S.layout.nodes[oldN]; }
      S.selected = newN;
    });
  }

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
        class: `wfe-node${S.selected === name ? ' selected' : ''}${S.validErr?.includes(name) ? ' invalid' : ''}`,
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

  const field = (lbl, ctrl) => el('label', { class: 'wfe-field' }, lbl, ctrl);
  const stSel = (val, fn) => el('select', { onChange: e => fn(e.target.value) }, el('option', { value: '', text: '—' }), ...Object.keys(S.def.states || {}).map(k => el('option', { value: k, text: k, selected: k === val })));
  const jsonF = (lbl, val, fn) => {
    const ta = el('textarea', { rows: 2, value: val == null ? '' : JSON.stringify(val, null, 2) });
    ta.addEventListener('change', () => { try { fn(ta.value.trim() ? JSON.parse(ta.value) : null); ta.style.borderColor = ''; } catch (_) { ta.style.borderColor = 'var(--rose)'; } });
    return field(lbl, ta);
  };

  function renderInspector() {
    const box = $('wfeInspector'); box.replaceChildren();
    const name = S.selected, st = name && S.def.states?.[name];
    if (!st) { box.append(el('p', { text: 'Select a state node to inspect or edit it.' })); return; }
    box.append(el('h3', { text: `${st.type} state` }), field('State name', el('input', { value: name, onChange: e => renameState(name, e.target.value) })),
      el('div', { style: 'display:flex;gap:6px' },
        el('button', { class: 'btn btn-ghost', type: 'button', text: S.def.start_at === name ? 'Start ✓' : 'Set start', onClick: () => markVisual(() => { S.def.start_at = name; }) }),
        el('button', { class: 'btn btn-ghost', type: 'button', text: 'Delete', onClick: () => markVisual(() => { delete S.def.states[name]; delete S.layout.nodes[name]; if (S.def.start_at === name) S.def.start_at = Object.keys(S.def.states)[0] || ''; S.selected = null; }) }),
      ));
    if (st.type === 'task') {
      const a = st.action ||= { kind: 'command', argv: [] };
      box.append(field('Action', el('select', { onChange: e => markVisual(() => { const k = e.target.value; st.action = k === 'omp_yolo' ? { kind: k, prompt: '', model: 'anthropic/claude-sonnet-4-5' } : k === 'git_publish' ? { kind: k } : { kind: 'command', argv: [] }; }) }, ...['omp_yolo', 'command', 'git_publish'].map(k => el('option', { value: k, text: k, selected: a.kind === k })))));
      if (a.kind === 'omp_yolo') box.append(field('Model', el('input', { value: a.model || '', onChange: e => markVisual(() => { a.model = e.target.value; }) })), field('Prompt', el('textarea', { rows: 3, value: a.prompt || '', onChange: e => markVisual(() => { a.prompt = e.target.value; }) })));
      if (a.kind === 'omp_yolo') {
        const mcpBox = el('div', { class: 'wfe-mcp', style: 'border:1px solid var(--border);padding:6px;border-radius:6px;display:flex;flex-direction:column;gap:4px' }, el('strong', { text: 'MCP Servers' }));
        const servers = Array.isArray(init.mcpServers) ? init.mcpServers : [];
        if (!servers.length) mcpBox.append(el('p', { text: 'No tenant MCP servers available. Bind a server to this workflow first.' }));
        for (const srv of servers) {
          const refs = Array.isArray(a.mcp_servers) ? a.mcp_servers : [];
          const refOf = refs.find(r => (typeof r === 'string' ? r : r?.name) === srv.name);
          const tools = refOf && typeof refOf === 'object' && Array.isArray(refOf.allowed_tools) ? refOf.allowed_tools.join(', ') : '';
          const ceiling = srv.bound ? (srv.ceiling_copy || '') : 'Not bound to this workflow';
          const row = el('div', { style: 'display:flex;flex-direction:column;gap:2px' },
            el('label', {}, el('input', { type: 'checkbox', checked: Boolean(refOf), onChange: e => markVisual(() => {
              a.mcp_servers ||= [];
              a.mcp_servers = a.mcp_servers.filter(r => (typeof r === 'string' ? r : r?.name) !== srv.name);
              if (e.target.checked) a.mcp_servers.push(srv.name);
              if (!a.mcp_servers.length) delete a.mcp_servers;
            }) }), ` ${srv.name} — ${ceiling}`),
          );
          if (refOf) row.append(field('allowed_tools (comma-separated, empty = binding ceiling)', el('input', { value: tools, placeholder: srv.binding_allowed_tools ? srv.binding_allowed_tools.join(', ') : 'All tools (includes any current and future tools exposed by this server)', onChange: e => markVisual(() => {
            const list = e.target.value.split(',').map(s => s.trim()).filter(Boolean);
            a.mcp_servers = (a.mcp_servers || []).filter(r => (typeof r === 'string' ? r : r?.name) !== srv.name);
            a.mcp_servers.push(list.length ? { name: srv.name, allowed_tools: list } : srv.name);
          }) })));
          mcpBox.append(row);
        }
        box.append(mcpBox);
      }
      else if (a.kind === 'command') box.append(field('argv (JSON)', el('input', { value: JSON.stringify(a.argv || []), onChange: e => { try { const v = JSON.parse(e.target.value); if (Array.isArray(v)) markVisual(() => { a.argv = v; }); } catch (_) {} } })));
      else box.append(field('PR/MR base', el('input', { value: a.change_request_base || '', onChange: e => markVisual(() => { a.change_request_base = e.target.value || undefined; }) })),
        field('PR/MR title', el('input', { value: a.change_request_title || '', onChange: e => markVisual(() => { a.change_request_title = e.target.value || undefined; }) })),
        field('PR/MR body', el('textarea', { rows: 3, value: a.change_request_body || '', onChange: e => markVisual(() => { a.change_request_body = e.target.value || undefined; }) })));
      if (a.kind === 'omp_yolo' || a.kind === 'command') box.append(field('Max output (bytes, optional)', el('input', { type: 'number', min: 1, max: 10485760, placeholder: S.def.default_max_output_bytes ?? 'workflow default', value: a.max_output_bytes ?? '', onChange: e => markVisual(() => { const v = optPosInt(e.target.value); if (v != null) a.max_output_bytes = v; else delete a.max_output_bytes; }) })));
      box.append(field('Next', stSel(st.next || '', v => markVisual(() => { if (v) { st.next = v; delete st.end; } else delete st.next; }))),
        field('End', el('input', { type: 'checkbox', checked: Boolean(st.end), onChange: e => markVisual(() => { st.end = e.target.checked; if (st.end) delete st.next; }) })),
        jsonF('Retry rules (JSON)', st.retry || [], v => markVisual(() => { st.retry = Array.isArray(v) ? v : []; })),
        jsonF('Catch rules (JSON)', st.catch || [], v => markVisual(() => { st.catch = Array.isArray(v) ? v : []; })));
    } else if (st.type === 'wait_for_approval') {
      box.append(field('Prompt', el('input', { value: st.prompt || '', onChange: e => markVisual(() => { st.prompt = e.target.value; }) })),
        field('Plan artifact', el('input', { value: st.plan_artifact || 'plan.md', onChange: e => markVisual(() => { st.plan_artifact = e.target.value; }) })),
        field('Timeout (secs)', el('input', { type: 'number', value: st.timeout_secs ?? 86400, onChange: e => markVisual(() => { st.timeout_secs = Number(e.target.value) || 86400; }) })),
        field('On approve', stSel(st.on_approve || '', v => markVisual(() => { st.on_approve = v; }))),
        field('On reject', stSel(st.on_reject || '', v => markVisual(() => { st.on_reject = v; }))));
    } else if (st.type === 'choice') {
      (st.choices ||= []).forEach((c, i) => {
        const cond = c.condition || {}, op = Object.keys(cond)[0] || '', w = el('div', { style: 'border:1px solid var(--border);padding:6px;border-radius:6px;display:flex;flex-direction:column;gap:4px' });
        if (OPS.includes(op)) {
          const b = cond[op] || { variable: '$.ok', value: true };
          w.append(field(`#${i + 1} op`, el('select', { onChange: e => markVisual(() => { c.condition = { [e.target.value]: { variable: b.variable || '$.x', value: b.value ?? '' } }; }) }, ...OPS.map(o => el('option', { value: o, text: o, selected: o === op })))),
            field('Variable', el('input', { value: b.variable || '', onChange: e => markVisual(() => { b.variable = e.target.value; }) })),
            field('Value', el('input', { value: String(b.value ?? ''), onChange: e => markVisual(() => { b.value = op.startsWith('numeric') ? Number(e.target.value) : (op === 'boolean_equals' || op === 'is_present') ? e.target.value === 'true' : e.target.value; }) })));
        } else w.append(jsonF(`#${i + 1} condition (JSON)`, cond, v => { if (v) markVisual(() => { c.condition = v; }); }));
        w.append(field('Next', stSel(c.next || '', v => markVisual(() => { c.next = v; }))), el('button', { class: 'btn btn-ghost', type: 'button', text: 'Remove', onClick: () => markVisual(() => st.choices.splice(i, 1)) }));
        box.append(w);
      });
      box.append(el('button', { class: 'btn btn-ghost', type: 'button', text: '+ Add choice', onClick: () => markVisual(() => st.choices.push({ condition: { boolean_equals: { variable: '$.ok', value: true } }, next: '' })) }),
        field('Default', stSel(st.default || '', v => markVisual(() => { if (v) st.default = v; else delete st.default; }))));
    } else if (st.type === 'pass') {
      box.append(jsonF('Result (JSON)', st.result ?? null, v => markVisual(() => { if (v == null) delete st.result; else st.result = v; })),
        field('Next', stSel(st.next || '', v => markVisual(() => { if (v) { st.next = v; delete st.end; } else delete st.next; }))),
        field('End', el('input', { type: 'checkbox', checked: Boolean(st.end), onChange: e => markVisual(() => { st.end = e.target.checked; if (st.end) delete st.next; }) })));
    } else if (st.type === 'fail') {
      box.append(field('Error code', el('input', { value: st.error_code || '', onChange: e => markVisual(() => { st.error_code = e.target.value; }) })),
        field('Cause', el('input', { value: st.cause || '', onChange: e => markVisual(() => { st.cause = e.target.value; }) })));
    }
  }

  function renderBanners() {
    const b = $('wfeBanners'); b.replaceChildren();
    if (init.archived) b.append(el('div', { class: 'wfe-banner warn', text: 'This workflow is archived and read-only.' }));
    if (S.regenNotice) b.append(el('div', { class: 'wfe-banner warn', text: 'Visual edits regenerate YAML on sync/save (comments and custom key order are not preserved).' }));
    if (S.conflict) b.append(el('div', { class: 'wfe-banner err', text: S.conflict }));
    if (S.authExpired) b.append(el('div', { class: 'wfe-banner err' }, 'Session expired. Your draft is preserved in this tab.',
      el('a', { class: 'btn btn-ghost', href: '/ui/login', target: '_blank', rel: 'noopener noreferrer', text: 'Sign in again' }),
      el('button', { class: 'btn btn-primary', type: 'button', text: 'Retry', onClick: () => refreshCsrf(true) })));
    if (S.statusMsg) b.append(el('div', { class: 'wfe-banner ok', text: S.statusMsg }));
    $('wfStatusBadge').textContent = S.validErr ? 'Invalid' : isDirty() ? 'Unsaved' : 'Saved';
    $('wfeYamlErr').hidden = !S.validErr; $('wfeYamlErr').textContent = S.validErr; $('btnSave').disabled = Boolean(init.archived);
  }

  const post = (url, body, key) => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf, ...(key ? { 'Idempotency-Key': key } : {}) }, body: JSON.stringify(body) });
  const on401 = () => { S.authExpired = true; saveDraft(); renderBanners(); return false; };

  async function validateYaml(yaml) {
    const res = await post('/ui/workflows/validate', { yaml }); if (res.status === 401) return on401();
    const d = await res.json().catch(() => ({}));
    if (!res.ok || !d.valid) { S.validErr = d.error || d.detail || 'Validation failed'; renderBanners(); renderCanvas(); return false; }
    S.validErr = ''; S.def = d.def; pruneLayout(); if (!isEdit) $('wfName').value = S.def.name || '';
    if ($('wfMaxOut')) $('wfMaxOut').value = S.def.default_max_output_bytes ?? '';
    renderCanvas(); renderInspector(); renderBanners(); return true;
  }

  async function syncAstToYaml() {
    if (!S.visualDirty) return true;
    const res = await post('/ui/workflows/validate', { def: S.def }); if (res.status === 401) return on401();
    const d = await res.json().catch(() => ({}));
    if (!res.ok || !d.valid) { S.validErr = d.error || d.detail || 'Validation failed'; renderBanners(); renderCanvas(); return false; }
    S.validErr = ''; S.yaml = d.yaml; S.visualDirty = false; S.yamlDirty = true; $('wfeYaml').value = S.yaml;
    saveDraft(); renderBanners(); return true;
  }

  async function saveWorkflow() {
    S.pendingSave = true; S.conflict = ''; S.statusMsg = '';
    if (S.visualDirty && !(await syncAstToYaml())) return;
    if (!S.visualDirty && S.yamlDirty && !(await validateYaml(S.yaml))) return;
    pruneLayout();
    S.idemKey ||= `ui-wf-${crypto.randomUUID()}`;
    const url = isEdit ? `/ui/workflows/${init.workflowId}/revisions` : '/ui/workflows';
    const body = isEdit ? { workflow_yaml: S.yaml, layout: S.layout, expected_revision: init.latestRevision } : { workflow_yaml: S.yaml, description: S.description, layout: S.layout };
    const res = await post(url, body, S.idemKey); if (res.status === 401) return on401();
    const d = await res.json().catch(() => ({}));
    if (res.status === 409) { S.conflict = d.error || d.detail || 'Conflict saving workflow.'; S.pendingSave = false; renderBanners(); return; }
    if (!res.ok) { S.validErr = d.detail || d.error || `Save failed (${res.status})`; S.pendingSave = false; renderBanners(); return; }
    S.visualDirty = S.layoutDirty = S.yamlDirty = S.pendingSave = false; S.idemKey = null; clearDraft();
    const id = isEdit ? init.workflowId : d.workflow?.id;
    if (id) location.assign(`/ui/workflows/${id}`); else { S.statusMsg = 'Saved.'; renderBanners(); }
  }

  async function refreshCsrf(retry) {
    const res = await fetch('/ui/csrf', { headers: { Accept: 'application/json' } }); if (!res.ok) return;
    const d = await res.json().catch(() => ({}));
    if (d.csrf_token) { csrf = d.csrf_token; S.authExpired = false; renderBanners(); if (retry && S.pendingSave) await saveWorkflow(); }
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && S.authExpired) refreshCsrf(false); });

  const optPosInt = v => { const s = String(v ?? '').trim(); if (!s) return undefined; const n = Number(s); return Number.isInteger(n) && n > 0 ? n : undefined; };
  const applyHist = (from, to) => {
    const item = from.pop(); if (!item) return; to.push(snap());
    Object.assign(S, item, { layoutDirty: true }); $('wfeYaml').value = S.yaml;
    if ($('wfMaxOut')) $('wfMaxOut').value = S.def.default_max_output_bytes ?? '';
    saveDraft(); render();
  };
  $('wfName').value = isEdit ? init.name : (S.def.name || ''); $('wfName').readOnly = isEdit;
  $('wfName').addEventListener('change', e => { if (!isEdit) markVisual(() => { S.def.name = e.target.value.trim(); }); });
  $('wfDesc').value = S.description; $('wfDesc').readOnly = isEdit;
  $('wfDesc').addEventListener('input', e => { if (!isEdit) { S.description = e.target.value; S.yamlDirty = true; saveDraft(); renderBanners(); } });
  if ($('wfMaxOut')) {
    $('wfMaxOut').value = S.def.default_max_output_bytes ?? '';
    $('wfMaxOut').addEventListener('change', e => markVisual(() => {
      const v = optPosInt(e.target.value);
      if (v != null) S.def.default_max_output_bytes = v; else delete S.def.default_max_output_bytes;
    }));
  }
  $('wfeYaml').value = S.yaml;
  $('wfeYaml').addEventListener('input', e => {
    S.yaml = e.target.value; S.yamlDirty = true; S.visualDirty = false; S.idemKey = null; saveDraft(); renderBanners();
    clearTimeout(yamlTimer); yamlTimer = setTimeout(() => validateYaml(S.yaml), 350);
  });
  for (const btn of document.querySelectorAll('[data-mode]')) btn.addEventListener('click', async () => {
    const next = btn.dataset.mode;
    if ((next === 'yaml' || next === 'split') && S.visualDirty && !(await syncAstToYaml())) return;
    S.mode = next; $('wfeWorkspace').dataset.view = next;
    for (const b of document.querySelectorAll('[data-mode]')) b.className = `btn ${b.dataset.mode === next ? 'btn-primary' : 'btn-ghost'}`;
    if (next !== 'yaml') renderCanvas();
  });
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
  $('btnUndo').addEventListener('click', () => applyHist(S.undo, S.redo));
  $('btnRedo').addEventListener('click', () => applyHist(S.redo, S.undo));
  $('btnDiscard').addEventListener('click', () => { clearDraft(); location.reload(); });
  $('btnSave').addEventListener('click', saveWorkflow);

  const render = () => { renderCanvas(); renderInspector(); renderBanners(); syncUndo(); };
  render();
})();
