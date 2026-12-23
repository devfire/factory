  const isDirty = () => S.visualDirty || S.layoutDirty || S.yamlDirty;
  const snap = () => ({ def: clone(S.def), layout: clone(S.layout), yaml: S.yaml, visualDirty: S.visualDirty, yamlDirty: S.yamlDirty, yamlPending: S.yamlPending });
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

  const applyHist = (from, to) => {
    const item = from.pop(); if (!item) return; to.push(snap());
    clearTimeout(yamlTimer);
    Object.assign(S, item, { layoutDirty: true, textRev: S.textRev + 1, lastTyped: 0, checkedDef: '', relayout: false });
    S.validErr = !S.visualDirty && !S.yamlDirty ? init.defError || '' : '';
    $('wfeYaml').value = S.yaml;
    if ($('wfMaxOut')) $('wfMaxOut').value = S.def.default_max_output_bytes ?? '';
    saveDraft(); render();
    if (!S.visualDirty && (S.yamlDirty || S.yamlPending)) validateYaml(S.yaml);
  };
  $('btnUndo').addEventListener('click', () => applyHist(S.undo, S.redo));
  $('btnRedo').addEventListener('click', () => applyHist(S.redo, S.undo));
  $('btnDiscard').addEventListener('click', () => { clearDraft(); location.reload(); });
  $('btnSave').addEventListener('click', saveWorkflow);
