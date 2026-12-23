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
