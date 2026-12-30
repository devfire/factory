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
  const draftKey = `factory:wf-draft:${init.draftScope || 'anon'}:${init.workflowId || (init.fromSnapshot ? `snapshot:${init.fromSnapshot}` : 'new')}`, isEdit = init.mode === 'edit';
  let csrf = init.csrfToken || '', draftWire = null, linkMenu = null, yamlTimer;
  const S = {
    mode: 'visual', yaml: init.yaml || '', def: init.def || { version: '1', name: init.name || '', start_at: '', states: {} },
    layout: init.layout || { nodes: {}, viewport: { x: 40, y: 40, zoom: 1 } }, description: init.description || '',
    selected: null, selEdge: null, visualDirty: false, layoutDirty: false, yamlDirty: false, regenNotice: false,
    validErr: '', conflict: '', netErr: '', authExpired: false, scopeErr: '', statusMsg: '', saving: false, pendingSave: false, undo: [], redo: [], idemKey: null,
  };
  S.layout.nodes ||= {}; S.layout.viewport ||= { x: 40, y: 40, zoom: 1 };
  // Layout keys must track the current state names: the server validates
  // layout against the def (unknown node -> 422), so a YAML rename/delete
  // must not leave orphaned positions behind on save.
  function pruneLayout() {
    const states = S.def.states || {};
    for (const k of Object.keys(S.layout.nodes || {})) if (!Object.prototype.hasOwnProperty.call(states, k)) delete S.layout.nodes[k];
    if (S.selected && !Object.prototype.hasOwnProperty.call(states, S.selected)) S.selected = null;
  }

  // Resolves to null, with a banner explaining why, when the server cannot be reached.
  const request = async (url, options) => {
    let res = null, error = '';
    try { res = await fetch(url, options); } catch (_) { error = 'Could not reach the server. Your draft is preserved in this tab; check your connection and try again.'; }
    if (error || S.netErr) { S.netErr = error; renderBanners(); }
    return res;
  };
  // Also resolves to null when the session has expired. Only a save interrupted
  // that way is resumed by the banner's Retry.
  const post = async (url, body, key) => {
    const res = await request(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf, ...(key ? { 'Idempotency-Key': key } : {}) }, body: JSON.stringify(body) });
    if (res?.status !== 401) return res;
    S.authExpired = true; S.pendingSave ||= S.saving; saveDraft(); renderBanners(); return null;
  };

  const optPosInt = v => { const s = String(v ?? '').trim(); if (!s) return undefined; const n = Number(s); return Number.isInteger(n) && n > 0 ? n : undefined; };
  function render() { syncHeader(); renderCanvas(); renderInspector(); renderBanners(); syncUndo(); }
