  // The definition and the YAML text are two views of one workflow. A visual
  // edit makes the definition authoritative until the YAML is regenerated
  // (`visualDirty`); typing or importing makes the text authoritative until the
  // server can read it back into a definition (`yamlPending`). Visual editing is
  // paused while text is pending, so neither side can overwrite the other.
  Object.assign(S, { yamlPending: false, textRev: 0, lastTyped: 0, checkedDef: '', relayout: false, needsFit: false, importErr: '' });
  const MAX_YAML_BYTES = 64 * 1024; // factory_dsl::MAX_WORKFLOW_YAML_BYTES
  let checkTimer;

  function renderBanners() {
    const b = $('wfeBanners'); b.replaceChildren();
    if (init.archived) b.append(el('div', { class: 'wfe-banner warn', text: 'This workflow is archived and read-only.' }));
    if (S.regenNotice) b.append(el('div', { class: 'wfe-banner warn', text: 'Visual edits regenerate YAML (comments and custom key order are not preserved).' }));
    if (S.conflict) b.append(el('div', { class: 'wfe-banner err', text: S.conflict }));
    if (S.authExpired) b.append(el('div', { class: 'wfe-banner err' }, 'Session expired. Your draft is preserved in this tab.',
      el('a', { class: 'btn btn-ghost', href: '/ui/login', target: '_blank', rel: 'noopener noreferrer', text: 'Sign in again' }),
      el('button', { class: 'btn btn-primary', type: 'button', text: 'Retry', onClick: () => refreshCsrf(true) })));
    if (S.statusMsg) b.append(el('div', { class: 'wfe-banner ok', text: S.statusMsg }));
    if (S.importErr) b.append(el('div', { class: 'wfe-banner err', text: S.importErr }));
    if (S.validErr) b.append(el('div', { class: 'wfe-banner err wfe-problems', text: S.validErr }));
    if (S.yamlPending && S.mode === 'visual') b.append(el('div', { class: 'wfe-banner warn wfe-paused', text: 'The YAML has not been applied to the graph, so visual editing is paused. Fix it in the YAML view, or Undo.' }));
    $('wfStatusBadge').textContent = S.validErr ? 'Invalid' : isDirty() ? 'Unsaved' : 'Saved';
    $('btnSave').disabled = Boolean(init.archived);
    $('wfeCanvas').inert = $('wfeInspector').inert = S.yamlPending;
    // These edit the definition, which would leave the visible YAML behind.
    for (const id of ['btnAdd', 'addKind', 'btnLayout', 'wfName', 'wfMaxOut']) $(id).inert = S.yamlPending || S.mode === 'yaml';
    scheduleCheck();
  }

  // Every visual edit ends in renderBanners, so this is where the YAML and the
  // error list catch up with the definition.
  function scheduleCheck() {
    if (!S.visualDirty || S.yamlPending) return;
    const def = JSON.stringify(S.def);
    if (def === S.checkedDef) return;
    S.checkedDef = def; clearTimeout(checkTimer); checkTimer = setTimeout(syncAstToYaml, 250);
  }

  function fitIfNeeded() {
    const box = $('wfeCanvas'), nodes = Object.values(S.layout.nodes);
    if (!S.needsFit || !box.clientWidth || !nodes.length) return;
    const xs = nodes.map(n => n.x), ys = nodes.map(n => n.y);
    const left = Math.min(...xs), top = Math.min(...ys), width = Math.max(...xs) + 200 - left, height = Math.max(...ys) + 70 - top;
    const zoom = Math.max(0.2, Math.min(1, (box.clientWidth - 40) / width, (box.clientHeight - 40) / height));
    S.layout.viewport = { x: (box.clientWidth - width * zoom) / 2 - left * zoom, y: (box.clientHeight - height * zoom) / 2 - top * zoom, zoom };
    S.needsFit = false; renderCanvas();
  }

  // Ranks states that have no position like Auto-layout does, without moving
  // the ones already placed.
  function placeStates() {
    const names = Object.keys(S.def.states || {}), kept = S.relayout ? {} : S.layout.nodes;
    S.relayout = false;
    if (names.every(n => Object.hasOwn(kept, n))) return;
    const viewport = S.layout.viewport, placed = { ...kept };
    autoLayout(false);
    for (const name of names.filter(n => !Object.hasOwn(kept, n))) {
      const at = { ...S.layout.nodes[name] };
      while (Object.values(placed).some(p => Math.abs(p.x - at.x) < 220 && Math.abs(p.y - at.y) < 90)) at.y += 130;
      placed[name] = at;
    }
    S.layout.nodes = placed; S.layout.viewport = viewport; S.needsFit = true;
  }

  // Applies whatever the server can read, valid or not; only unreadable text
  // stays pending.
  async function validateYaml(yaml) {
    clearTimeout(yamlTimer);
    const rev = S.textRev;
    const res = await post('/ui/workflows/validate', { yaml }); if (res.status === 401) return on401();
    const d = await res.json().catch(() => ({}));
    if (rev !== S.textRev) return false;
    const valid = res.ok && Boolean(d.valid);
    S.validErr = valid ? '' : d.error || d.detail || 'Validation failed';
    if (res.ok && d.def) {
      S.def = d.def; S.yamlPending = false; pruneLayout(); placeStates();
      if (!isEdit) $('wfName').value = S.def.name || '';
      $('wfMaxOut').value = S.def.default_max_output_bytes ?? '';
      renderInspector();
    }
    renderCanvas(); renderBanners(); fitIfNeeded(); return valid;
  }

  async function syncAstToYaml() {
    if (!S.visualDirty) return true;
    const rev = S.textRev, sent = JSON.stringify(S.def);
    const res = await post('/ui/workflows/validate', { def: S.def }); if (res.status === 401) return on401();
    const d = await res.json().catch(() => ({}));
    if (rev !== S.textRev || sent !== JSON.stringify(S.def)) return false;
    const valid = res.ok && Boolean(d.valid);
    S.validErr = valid ? '' : d.error || d.detail || 'Validation failed';
    // A definition too malformed to convert is still shown, as JSON (which is
    // YAML); it stays authoritative so it can be repaired visually.
    S.yaml = d.yaml ?? JSON.stringify(S.def, null, 2);
    if (d.yaml) S.visualDirty = false;
    S.yamlDirty = true; $('wfeYaml').value = S.yaml;
    saveDraft(); renderCanvas(); renderBanners(); return valid;
  }

  // Makes `text` the authoritative source until the server has read it.
  function takeText(text) {
    S.textRev += 1; S.yaml = text; S.yamlDirty = S.yamlPending = true; S.visualDirty = false; S.idemKey = null;
    saveDraft(); renderBanners();
  }

  async function setMode(next) {
    S.mode = next; S.lastTyped = 0; $('wfeWorkspace').dataset.view = next;
    for (const b of document.querySelectorAll('[data-mode]')) b.className = `btn ${b.dataset.mode === next ? 'btn-primary' : 'btn-ghost'}`;
    renderBanners();
    if (next === 'yaml') { await syncAstToYaml(); return; }
    if (S.yamlPending) await validateYaml(S.yaml);
    renderCanvas(); fitIfNeeded();
  }

  async function importFile(file) {
    if (!file || init.archived) return;
    S.importErr = file.size > MAX_YAML_BYTES ? `${file.name} is ${file.size} bytes; the maximum is ${MAX_YAML_BYTES}.` : '';
    if (S.importErr) { renderBanners(); return; }
    const text = await file.text();
    if (isDirty() && !window.confirm(`Replace your unsaved work with ${file.name}?`)) return;
    push(); S.lastTyped = 0; S.selected = null; S.regenNotice = false; S.relayout = true;
    $('wfeYaml').value = text; takeText(text);
    await validateYaml(text);
    if (S.yamlPending) await setMode('yaml');
  }

  async function downloadYaml() {
    await syncAstToYaml();
    if (S.authExpired) return;
    const name = (isEdit ? init.name : S.def.name) || 'workflow';
    const url = URL.createObjectURL(new Blob([S.yaml], { type: 'application/yaml' }));
    el('a', { href: url, download: `${name.replace(/[^\w.-]/g, '_')}.yaml` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  $('wfeYaml').value = S.yaml;
  $('wfeYaml').addEventListener('input', e => {
    // One undo step per burst of typing, not per keystroke.
    if (Date.now() - S.lastTyped > 1000) push();
    S.lastTyped = Date.now();
    takeText(e.target.value);
    clearTimeout(yamlTimer); yamlTimer = setTimeout(() => validateYaml(S.yaml), 350);
  });
  for (const btn of document.querySelectorAll('[data-mode]')) btn.addEventListener('click', () => setMode(btn.dataset.mode));


  $('btnImport').disabled = Boolean(init.archived);
  $('btnImport').addEventListener('click', () => $('wfeFile').click());
  $('wfeFile').addEventListener('change', e => { const [file] = e.target.files; e.target.value = ''; importFile(file); });
  $('btnDownload').addEventListener('click', downloadYaml);
  const carriesFiles = e => e.dataTransfer?.types.includes('Files');
  $('wfeWorkspace').addEventListener('dragover', e => { if (carriesFiles(e)) e.preventDefault(); });
  $('wfeWorkspace').addEventListener('drop', e => { if (carriesFiles(e)) { e.preventDefault(); importFile(e.dataTransfer.files[0]); } });

  // A restored draft's typed text, or a stored definition the server could not
  // load, has to be read back before the canvas can be trusted.
  if (!S.visualDirty && (init.defError || (!$('btnDiscard').hidden && S.yamlDirty))) { S.yamlPending = true; validateYaml(S.yaml); }
