  // State inspector. The panel is re-rendered by patching the existing DOM, so
  // focus, the caret and a pending click survive an edit. Controls therefore
  // bind through on* properties (replaced on patch), never addEventListener.
  const defaultState = k => ({
    task: { type: 'task', action: { kind: 'command', argv: ['true'] }, end: true },
    wait_for_approval: { type: 'wait_for_approval', prompt: 'Review plan', plan_artifact: 'plan.md', timeout_secs: 86400, on_approve: '', on_reject: '' },
    choice: { type: 'choice', choices: [] }, pass: { type: 'pass', end: true },
    fail: { type: 'fail', error_code: 'FAILED', cause: 'Workflow failed' }, succeed: { type: 'succeed' },
  }[k] || { type: 'succeed' });

  const uids = new WeakMap();
  let lastUid = 0, shownState = null, deleteNotice = null;
  const uid = o => uids.get(o) ?? (uids.set(o, ++lastUid), lastUid);
  const hasState = n => Object.prototype.hasOwnProperty.call(S.def.states || {}, n);
  const liveState = st => Object.values(S.def.states || {}).includes(st);
  const isWithin = (root, target) => root === target || (root !== null && typeof root === 'object' && Object.values(root).some(v => isWithin(v, target)));
  const put = (obj, key, v) => { if (v === undefined || v === '') delete obj[key]; else obj[key] = v; };

  // Input the model cannot hold: the field keeps the typed text and says why.
  // An entry lapses once the object it was typed into leaves the definition.
  const rejected = new Map(); // field key -> { owner, label, text, error }
  const rejectionKey = (owner, key) => `${uid(owner)}:${key}`;
  const inputProblem = () => {
    for (const r of rejected.values()) if (isWithin(S.def, r.owner)) return `Fix the inspector field “${r.label}” before saving: ${r.error}`;
    return '';
  };

  const h = (tag, { onchange, onclick, ...attrs }, ...kids) => Object.assign(el(tag, attrs, ...kids.filter(Boolean)), { onchange, onclick });
  const note = (text, cls = 'wfe-error') => text ? h('span', { class: cls, text }) : null;
  const button = (key, text, onclick) => h('button', { class: 'btn btn-ghost', type: 'button', 'data-k': key, 'data-f': key, text, onclick });
  const group = (key, ...kids) => h('div', { class: 'wfe-group', 'data-k': key }, ...kids);

  // One labelled control for the selected state. `parse(typed)` returns either an
  // error string (input rejected) or a function applying it to the definition.
  // `warn` flags a stored value the server would refuse.
  function control(path, label, value, parse, { type = 'text', options, warn, rows = 3, placeholder, key = path, owner } = {}) {
    owner ||= path.startsWith('action.') && path !== 'action.kind' ? shownState.action : shownState;
    const id = rejectionKey(owner, key), bad = rejected.get(id);
    const onchange = e => {
      const t = e.target, out = parse(t.type === 'checkbox' ? t.checked : t.value);
      if (typeof out === 'string') { rejected.set(id, { owner, label, text: t.value, error: out }); renderInspector(); return; }
      rejected.delete(id); markVisual(out);
    };
    const attrs = { 'data-f': path, onchange, placeholder, 'aria-invalid': bad ? 'true' : null };
    const node = type === 'select' ? h('select', attrs, ...options.map(([v, text]) => h('option', { value: v, text })))
      : type === 'textarea' ? h('textarea', { ...attrs, rows }) : h('input', { ...attrs, type });
    node._v = bad ? bad.text : value;
    if (type === 'checkbox') node.checked = node._v; else node.value = node._v;
    return h('label', { class: 'wfe-field', 'data-k': `${uid(shownState)}:${key}` }, label, node, note(bad?.error) || note(warn, 'wfe-warn'));
  }
  const stateOptions = () => [['', '—'], ...Object.keys(S.def.states || {}).map(k => [k, k])];
  const stateSelect = (path, label, value, apply, opts) => control(path, label, value || '', v => () => apply(v), { type: 'select', options: stateOptions(), ...opts });
  const checkbox = (path, label, value, apply) => control(path, label, Boolean(value), v => () => apply(v), { type: 'checkbox' });
  const numberControl = (path, label, value, max, apply, opts) => control(path, label, String(value ?? ''), text => {
    const s = text.trim(), n = Number(s);
    if (s && !(Number.isInteger(n) && n >= 1 && n <= max)) return `Enter a whole number from 1 to ${max}.`;
    return () => apply(s ? n : undefined);
  }, opts);
  // Empty text means "unset"; anything else must be JSON accepted by `check`.
  const jsonControl = (path, label, value, check, apply, opts) => control(path, label, value === undefined ? '' : JSON.stringify(value, null, 2), text => {
    let v;
    if (text.trim()) {
      try { v = JSON.parse(text); } catch (error) { return `Invalid JSON: ${error.message}`; }
      const problem = check(v); if (problem) return problem;
    }
    return () => apply(v);
  }, { type: 'textarea', rows: 2, ...opts });

  const nameProblem = (name, current) => {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(name) || name === '__proto__') return 'Use 1–64 letters, digits, “_” or “-”.';
    return name !== current && hasState(name) ? `A state named “${name}” already exists.` : '';
  };
  function renameState(oldN, newN) {
    const next = {}; for (const [k, v] of Object.entries(S.def.states)) next[k === oldN ? newN : k] = v;
    S.def.states = next; if (S.def.start_at === oldN) S.def.start_at = newN;
    for (const st of Object.values(S.def.states)) {
      for (const f of ['next', 'on_approve', 'on_reject', 'default']) if (st[f] === oldN) st[f] = newN;
      for (const c of [...(st.choices || []), ...(st.catch || [])]) if (c.next === oldN) c.next = newN;
    }
    if (oldN !== newN && S.layout.nodes[oldN]) { S.layout.nodes[newN] = S.layout.nodes[oldN]; delete S.layout.nodes[oldN]; }
    if (S.selected === oldN) S.selected = newN;
  }

  // Removes every reference to the deleted state and says which were removed.
  function deleteState(name) {
    markVisual(() => {
      delete S.def.states[name]; delete S.layout.nodes[name];
      const cleared = [];
      for (const [from, st] of Object.entries(S.def.states)) {
        const drop = (obj, f, what, apply) => { if (obj?.[f] === name) { apply(); cleared.push(`${from} (${what})`); } };
        drop(st, 'next', 'next', () => delete st.next);
        drop(st, 'default', 'default', () => delete st.default);
        drop(st, 'on_approve', 'on approve', () => { st.on_approve = ''; });
        drop(st, 'on_reject', 'on reject', () => { st.on_reject = ''; });
        (st.choices || []).forEach((c, i) => drop(c, 'next', `choice #${i + 1}`, () => { c.next = ''; }));
        (st.catch || []).forEach((c, i) => drop(c, 'next', `catch #${i + 1}`, () => { c.next = ''; }));
      }
      if (S.def.start_at === name) { S.def.start_at = Object.keys(S.def.states)[0] || ''; if (S.def.start_at) cleared.push(`start state is now ${S.def.start_at}`); }
      S.selected = null;
      deleteNotice = { def: S.def, text: cleared.length ? `Deleted “${name}”. Updated: ${cleared.join(', ')}.` : '' };
    });
  }

  // DOM patching: children are matched by data-k (else tag), in order.
  const nodeKey = n => n.nodeType === 1 ? n.dataset.k || n.nodeName : '#text';
  function patchChildren(old, next) {
    const pool = new Map();
    for (const c of old.childNodes) { const k = nodeKey(c); if (!pool.has(k)) pool.set(k, []); pool.get(k).push(c); }
    const wanted = [...next.childNodes].map(n => { const o = pool.get(nodeKey(n))?.shift(); if (o) patchNode(o, n); return o || n; });
    for (const c of [...old.childNodes]) if (!wanted.includes(c)) c.remove();
    wanted.forEach((n, i) => { if (old.childNodes[i] !== n) old.insertBefore(n, old.childNodes[i] || null); });
  }
  function patchNode(old, next) {
    if (old.nodeType !== 1) { if (old.nodeValue !== next.nodeValue) old.nodeValue = next.nodeValue; return; }
    for (const { name } of [...old.attributes]) if (!next.hasAttribute(name)) old.removeAttribute(name);
    for (const { name, value } of next.attributes) if (old.getAttribute(name) !== value) old.setAttribute(name, value);
    old.onchange = next.onchange; old.onclick = next.onclick;
    patchChildren(old, next);
    if (!('_v' in next)) return;
    // A text field is only overwritten when its source changed, not while typing.
    if (old.type === 'checkbox') old.checked = next._v;
    else if (old.nodeName === 'SELECT' || old._v !== next._v) old.value = next._v;
    old._v = next._v;
  }

  function stateControls(name, st) {
    const sid = uid(st);
    const head = [
      h('h3', { 'data-k': `${sid}:title`, text: `${st.type} state` }),
      control('name', 'State name', name, text => {
        const to = text.trim();
        return nameProblem(to, name) || (() => renameState(name, to));
      }),
      h('div', { class: 'wfe-row', 'data-k': `${sid}:actions` },
        button('start', S.def.start_at === name ? 'Start ✓' : 'Set start', () => markVisual(() => { S.def.start_at = name; })),
        button('delete', 'Delete', () => deleteState(name))),
    ];
    const body = { task: taskControls, choice: choiceControls, wait_for_approval: waitControls, pass: passControls, fail: failControls }[st.type];
    return [...head, ...(body ? body(st) : [])];
  }

  function renderInspector() {
    const box = $('wfeInspector'), name = S.selected, st = name && hasState(name) ? S.def.states[name] : null;
    // Switching states: commit what is still being typed into the old one first.
    if (shownState && shownState !== st && liveState(shownState) && box.contains(document.activeElement)) {
      shownState = null; document.activeElement.blur(); renderInspector(); return;
    }
    shownState = st;
    syncMaxOutError();
    const next = document.createElement('div');
    if (st) next.append(...stateControls(name, st).filter(Boolean)); // conditional controls are `false` when off
    else {
      next.append(h('p', { text: 'Select a state node to inspect or edit it.' }));
      if (deleteNotice?.def === S.def && deleteNotice.text) next.append(h('p', { class: 'wfe-warn', role: 'status', text: deleteNotice.text }));
    }
    patchChildren(box, next);
  }

  $('wfName').value = isEdit ? init.name : (S.def.name || ''); $('wfName').readOnly = isEdit;
  $('wfName').addEventListener('change', e => { if (!isEdit) markVisual(() => { S.def.name = e.target.value.trim(); }); });
  $('wfDesc').value = S.description; $('wfDesc').readOnly = isEdit;
  $('wfDesc').addEventListener('input', e => { if (!isEdit) { S.description = e.target.value; S.yamlDirty = true; saveDraft(); renderBanners(); } });
  const maxOutError = el('span', { class: 'wfe-error', hidden: true });
  let maxOutTyped = null;
  const clearMaxOutError = () => {
    maxOutTyped = null; maxOutError.hidden = true; $('wfMaxOut').removeAttribute('aria-invalid'); rejected.delete('meta:max');
  };
  // Undo and YAML edits overwrite the field, which retires its error.
  function syncMaxOutError() { if (maxOutTyped !== null && $('wfMaxOut').value !== maxOutTyped) clearMaxOutError(); }
  if ($('wfMaxOut')) {
    $('wfMaxOut').value = S.def.default_max_output_bytes ?? '';
    $('wfMaxOut').after(maxOutError);
    $('wfMaxOut').addEventListener('change', e => {
      const input = e.target, v = optPosInt(input.value);
      if (input.validity.badInput || (input.value.trim() && !(v <= 10485760))) {
        maxOutTyped = input.value;
        maxOutError.textContent = 'Enter a whole number from 1 to 10485760.'; maxOutError.hidden = false;
        input.setAttribute('aria-invalid', 'true');
        rejected.set('meta:max', { owner: S.def, label: 'Max output (bytes)', text: input.value, error: maxOutError.textContent });
        return;
      }
      clearMaxOutError();
      markVisual(() => put(S.def, 'default_max_output_bytes', v));
    });
  }
