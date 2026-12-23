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
