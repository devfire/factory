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

  const initText = $('workflow-initial-data')?.textContent || 'null';
  const init = JSON.parse(initText);
  if (!init) return;
  // Integers above 2^53 lose precision in JavaScript numbers, so a visual
  // edit would silently round them (e.g. a pass state's result). Detect
  // them in the raw payload (and in the YAML text, where the same digits
  // appear inside a string) before any parsing can hide them (#490).
  function hasUnsafeInteger(text) {
    if (!text) return false;
    for (let i = 0; i < text.length;) {
      const ch = text[i];
      if (ch === '"' || ch === "'") {
        const quote = ch; i++;
        while (i < text.length && text[i] !== quote) { if (text[i] === '\\') i++; i++; }
        i++; continue;
      }
      if (ch === '#') { while (i < text.length && text[i] !== '\n') i++; continue; }
      if (ch === '-' || (ch >= '0' && ch <= '9')) {
        let j = i; if (text[j] === '-') j++;
        let digits = ''; while (j < text.length && text[j] >= '0' && text[j] <= '9') { digits += text[j]; j++; }
        if (text[j] === '.' || text[j] === 'e' || text[j] === 'E') { while (j < text.length && /[0-9.eE+-]/.test(text[j])) j++; i = j; continue; }
        if (digits && digits[0] !== '0' && BigInt(digits) > 9007199254740991n) return true;
        i = Math.max(j, i + 1); continue;
      }
      i++;
    }
    return false;
  }
  const precisionLoss = hasUnsafeInteger(initText) || hasUnsafeInteger(init.yaml);
  const draftKey = `factory:wf-draft:${init.draftScope || 'anon'}:${init.workflowId || (init.fromSnapshot ? `snapshot:${init.fromSnapshot}` : 'new')}`;
  let isEdit = init.mode === 'edit';
  let csrf = init.csrfToken || '', draftWire = null, linkMenu = null, yamlTimer;
  const S = {
    mode: 'visual', yaml: init.yaml || '', def: init.def || { version: '1', name: init.name || '', start_at: '', states: {} },
    layout: init.layout || { nodes: {}, viewport: { x: 40, y: 40, zoom: 1 } }, description: init.description || '',
    selected: null, selEdge: null, visualDirty: false, layoutDirty: false, yamlDirty: false, regenNotice: false,
    validErr: '', conflict: '', netErr: '', authExpired: false, scopeErr: '', statusMsg: '', saving: false, pendingSave: false, undo: [], redo: [], idemKey: null,
    precisionLoss,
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
