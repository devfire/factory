  // Dirty state is a comparison with the saved content, not a record of edits, so
  // that undoing or retyping a change counts as no change.
  const canon = v => JSON.stringify(v, (_, x) => x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map(k => [k, x[k]])) : x);
  const posOf = name => S.layout.nodes[name] || { x: 20, y: 20 }; // defensive: missing cards are placed in restoreDraft
  const content = () => ({
    yaml: S.yaml, def: canon(S.def), description: S.description,
    nodes: Object.fromEntries(Object.keys(S.def.states || {}).map(n => [n, { ...posOf(n) }])),
  });
  let saved; // content() as the server has it; set by restoreDraft() before the first render
  const isDirty = () => (S.visualDirty ? canon(S.def) !== saved.def : S.yaml !== saved.yaml)
    || (!isEdit && S.description !== saved.description)
    || Object.entries(saved.nodes).some(([n, p]) => { const q = S.layout.nodes[n]; return q && (q.x !== p.x || q.y !== p.y); });
  // A new workflow, or an older revision being restored, is publishable as is.
  const isBlank = () => !S.yaml.trim() && !Object.keys(S.def.states || {}).length;
  const canSave = () => !S.saving && !init.archived && !isBlank() && (!isEdit || init.editingRevision !== init.latestRevision || isDirty());
  const snap = () => ({ def: clone(S.def), layout: clone(S.layout), yaml: S.yaml, visualDirty: S.visualDirty, yamlDirty: S.yamlDirty, yamlPending: S.yamlPending });
  // Each older revision opened for editing has its own draft. The latest one is
  // not numbered, so its draft still turns up (as a conflict) after a publish.
  const slot = isEdit && init.editingRevision !== init.latestRevision ? `${draftKey}@r${init.editingRevision}` : draftKey;
  const current = () => ({ revision: init.latestRevision ?? null, sha256: init.latestSha256 ?? null });
  let base = current(), discarding = false; // base: what the draft was started from
  const clearDraft = () => { try { sessionStorage.removeItem(slot); } catch (_) {} base = current(); $('btnDiscard').hidden = true; };
  const saveDraft = () => {
    if (!isDirty()) return clearDraft();
    try {
      sessionStorage.setItem(slot, JSON.stringify({
        yaml: S.yaml, def: S.def, layout: S.layout, description: S.description,
        visualDirty: S.visualDirty, layoutDirty: S.layoutDirty, yamlDirty: S.yamlDirty,
        base_revision: base.revision, base_sha256: base.sha256,
      }));
      $('btnDiscard').hidden = false;
    } catch (_) {}
  };
  // The header inputs mirror S; undo and redo change S underneath them.
  // Written only when the source changes, so a rejected entry stays visible.
  const mirrored = new Map();
  const mirror = (id, value) => { if ($(id) && mirrored.get(id) !== value) { mirrored.set(id, value); $(id).value = value; } };
  const syncHeader = () => {
    mirror('wfName', isEdit ? init.name : (S.def.name || ''));
    mirror('wfDesc', S.description);
    mirror('wfMaxOut', String(S.def.default_max_output_bytes ?? ''));
  };

  function restoreDraft() {
    // A stored layout may lack a state (e.g. added by a later revision); give
    // it the same free spot renderCanvas would, before recording `saved`, so
    // opening the workflow does not immediately read as unsaved (#330 §6).
    for (const [name, st] of Object.entries(S.def.states || {})) S.layout.nodes[name] ||= freeSpot(estimateHeight(st));
    for (const st of Object.values(S.def.states || {})) if (st.action?.kind === 'omp_yolo') delete st.action.network;
    saved = content();
    try {
      const d = JSON.parse(sessionStorage.getItem(slot) || 'null');
      if (!d) return;
      Object.assign(S, { yaml: d.yaml ?? S.yaml, def: d.def ?? S.def, layout: d.layout ?? S.layout, description: d.description ?? S.description,
        visualDirty: Boolean(d.visualDirty), layoutDirty: Boolean(d.layoutDirty), yamlDirty: Boolean(d.yamlDirty) });
      // Drafts saved by the old editor carry `workspace` on git_publish
      // actions; the DSL rejects that field, so drop it on restore. The DSL
      // also rejects network: disabled on omp_yolo (#489); the editor no
      // longer offers that control, so drop it here too.
      for (const st of Object.values(S.def.states || {})) {
        if (st.action?.kind === 'git_publish') delete st.action.workspace;
        if (st.action?.kind === 'omp_yolo') delete st.action.network;
      }
      if (!isDirty()) return clearDraft();
      base = { revision: d.base_revision, sha256: d.base_sha256 };
      S.regenNotice = S.visualDirty; $('btnDiscard').hidden = false; $('wfeYaml').value = S.yaml; syncHeader();
      S.statusMsg = 'Restored an unsaved draft from this tab. Use “Discard draft” to drop it.';
      if (isEdit && (base.revision !== init.latestRevision || base.sha256 !== init.latestSha256)) {
        S.conflict = `Conflict: saved workflow is now at r${init.latestRevision} (draft started from r${base.revision ?? '?'}). Review before saving or discard draft.`;
      }
    } catch (_) {}
  }
  window.addEventListener('beforeunload', e => { if (!discarding && isDirty()) { e.preventDefault(); e.returnValue = ''; } });
  // A stored definition that no longer parses even leniently still opens
  // (YAML tab), but say why the canvas is empty instead of going blank.
  if (init.defError) S.validErr = init.defError;

  const syncUndo = () => { $('btnUndo').disabled = !S.undo.length; $('btnRedo').disabled = !S.redo.length; };
  const push = () => { S.undo.push(snap()); if (S.undo.length > 50) S.undo.shift(); S.redo = []; syncUndo(); };
  const markVisual = fn => { if (S.yamlPending || S.saving || S.precisionLoss) return; push(); fn(); S.visualDirty = true; S.regenNotice = true; S.idemKey = null; saveDraft(); render(); };
  const markLayout = fn => { if (S.yamlPending || S.saving || S.precisionLoss) return; push(); fn(); S.layoutDirty = true; S.idemKey = null; saveDraft(); renderCanvas(); renderBanners(); };

  async function saveWorkflow() {
    if (!canSave()) return;
    S.saving = true; S.pendingSave = false; renderBanners(); // inert while saving
    try { await submitWorkflow(); } finally { S.saving = false; renderBanners(); }
  }

  async function submitWorkflow() {
    S.conflict = ''; S.statusMsg = '';
    const problem = inputProblem();
    if (problem) { S.conflict = problem; renderBanners(); return; }
    if (S.visualDirty && !(await syncAstToYaml())) return;
    if (!S.visualDirty && S.yamlDirty && !(await validateYaml(S.yaml))) return;
    pruneLayout();
    S.idemKey ||= `ui-wf-${crypto.randomUUID()}`;
    const url = isEdit ? `/ui/workflows/${init.workflowId}/revisions` : '/ui/workflows';
    const body = isEdit ? { workflow_yaml: S.yaml, layout: S.layout, expected_revision: init.latestRevision } : { workflow_yaml: S.yaml, description: S.description, layout: S.layout };
    const sent = content();
    const res = await post(url, body, S.idemKey); if (!res) return;
    const d = await res.json().catch(() => ({}));
    if (res.status === 409) { S.conflict = d.detail || 'Conflict saving workflow.'; renderBanners(); return; }
    if (!res.ok) { S.validErr = d.detail || `Save failed (${res.status})`; renderBanners(); return; }
    // Edits made while the save was in flight are not in `sent`; keep them
    // dirty (and stay on the page) instead of silently discarding them (#330 §5).
    const unchanged = canon(content()) === canon(sent);
    if (unchanged) { S.visualDirty = S.layoutDirty = S.yamlDirty = false; S.idemKey = null; }
    // Adopt the saved revision/sha/id so a follow-up save after edits made
    // during the first one does not send a stale expected_revision (or
    // re-POST a create) and fail with a false conflict (#488).
    if (d.revision?.revision != null) { init.latestRevision = d.revision.revision; init.editingRevision = d.revision.revision; }
    if (d.revision?.workflow_sha256) init.latestSha256 = d.revision.workflow_sha256;
    if (d.workflow?.latest_revision != null) { init.latestRevision = d.workflow.latest_revision; init.editingRevision = d.workflow.latest_revision; }
    if (!isEdit && d.workflow?.id) { init.workflowId = d.workflow.id; init.mode = 'edit'; isEdit = true; }
    base = current();
    saved = sent; saveDraft();
    const id = isEdit ? init.workflowId : d.workflow?.id;
    if (id && unchanged) location.assign(`/ui/workflows/${id}`);
    else if (id) { S.statusMsg = 'Saved, but newer edits are still unsaved.'; renderBanners(); }
    else { S.statusMsg = 'Saved.'; renderBanners(); }
  }

  async function refreshCsrf(retry) {
    const res = await request('/ui/csrf', { headers: { Accept: 'application/json' } }); if (!res?.ok) return;
    const d = await res.json().catch(() => ({}));
    if (!d.csrf_token) return;
    // #396: a re-authenticated session lands in the personal tenant. Adopting
    // its CSRF token would save a new workflow into the wrong tenant (and
    // edits would 404 forever), so refuse to update CSRF or resume the save
    // when the fresh scope differs from this editor's draftScope.
    const expectedScope = init.draftScope || '';
    const newScope = d.draft_scope || (d.user_id && d.tenant_id ? `${d.user_id}:${d.tenant_id}` : '');
    if (expectedScope && newScope && newScope !== expectedScope) {
      const expectedTenant = expectedScope.split(':')[1];
      const newTenant = newScope.split(':')[1];
      const expectedName = init.tenantSlug || expectedTenant;
      const newName = d.tenant_slug || newTenant || 'your personal tenant';
      S.scopeErr = newScope.split(':')[0] !== expectedScope.split(':')[0]
        ? 'You signed in as a different user. This draft belongs to another user; sign in as the original user to resume saving.'
        : `You signed in to tenant ${newName}, but this editor was for tenant ${expectedName}. Switch back to ${expectedName} and Retry; saving now would use the wrong tenant.`;
      renderBanners();
      return;
    }
    S.scopeErr = '';
    const resume = retry && S.pendingSave;
    csrf = d.csrf_token; S.authExpired = S.pendingSave = false; renderBanners();
    if (resume) await saveWorkflow();
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && S.authExpired) refreshCsrf(false); });

  const applyHist = (from, to) => {
    const item = from.pop(); if (!item) return; to.push(snap());
    clearTimeout(yamlTimer);
    Object.assign(S, item, { layoutDirty: true, textRev: S.textRev + 1, lastTyped: 0, checkedDef: '', relayout: false });
    S.validErr = !S.visualDirty && !S.yamlDirty ? init.defError || '' : '';
    $('wfeYaml').value = S.yaml;
    saveDraft(); render();
    if (!S.visualDirty && (S.yamlDirty || S.yamlPending)) validateYaml(S.yaml);
  };
  $('btnUndo').addEventListener('click', () => applyHist(S.undo, S.redo));
  $('btnRedo').addEventListener('click', () => applyHist(S.redo, S.undo));
  $('btnDiscard').addEventListener('click', () => { discarding = true; clearDraft(); location.reload(); });
  $('btnSave').addEventListener('click', saveWorkflow);
