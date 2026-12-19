(() => {
  'use strict';

  const workflow = document.getElementById('workflow');
  const drawer = document.querySelector('dialog');

  // Highlight the nav entry for the page actually being shown.
  const navPage = location.pathname.startsWith('/ui/workflows') ? '/ui/workflows' : '/ui';
  for (const item of document.querySelectorAll('.nav-item')) {
    item.classList.toggle('active', item.getAttribute('href') === navPage);
  }
  const search = document.getElementById('searchInput');
  const filters = document.querySelectorAll('[data-filter]');
  const runRows = () => document.querySelectorAll('tr[data-run-id]');

  function showSection(root, hash) {
    const stage = hash.startsWith('#stage-') ? hash.slice(7) : '';
    const tabs = root.querySelectorAll('.detail-tab');
    const active = stage ? '#tasks' : Array.from(tabs).find(tab => tab.hash === hash)?.hash ||
      (root.querySelector('#approval form') ? '#approval' : '#plan');
    for (const tab of tabs) {
      const current = tab.hash === active;
      tab.classList.toggle('active', current);
      tab.setAttribute('aria-current', String(current));
      root.querySelector(tab.hash).hidden = !current;
    }
    const summary = root.querySelector('#stageSummary');
    summary.hidden = !stage;
    let count = 0;
    for (const row of root.querySelectorAll('[data-task]')) {
      row.hidden = Boolean(stage && row.dataset.task !== stage);
      if (!row.hidden) count++;
    }
    summary.textContent = `${stage} · ${count} recorded ${count === 1 ? 'visit' : 'visits'}`;
    root.querySelector('.detail-body').scrollTop = 0;
  }

  // ---------- Stage event wheels ----------
  // iPhone-picker style: the row nearest the center band is emphasized and
  // off-center rows curve away (rotateX) and fade. Purely presentational:
  // the wheel is a native scroll container with snap-to-row.
  function paintWheel(wheel) {
    const center = wheel.getBoundingClientRect().top + wheel.clientHeight / 2;
    for (const row of wheel.querySelectorAll('.wheel-row')) {
      const rect = row.getBoundingClientRect();
      if (!rect.height) continue;
      const dist = ((rect.top + rect.height / 2) - center) / rect.height;
      const clamped = Math.max(-3, Math.min(3, dist));
      row.style.transform = `rotateX(${(-clamped * 16).toFixed(1)}deg) scale(${(1 - Math.min(Math.abs(clamped) * 0.05, 0.15)).toFixed(3)})`;
      row.style.opacity = String(1 - Math.min(Math.abs(clamped) * 0.38, 0.8));
      row.classList.toggle('is-centered', Math.abs(dist) < 0.5);
    }
  }

  function centerRow(wheel, row) {
    if (!row) return;
    const wheelRect = wheel.getBoundingClientRect();
    const rect = row.getBoundingClientRect();
    if (!wheelRect.height || !rect.height) return;
    wheel.scrollTop += (rect.top - wheelRect.top) - (wheelRect.height - rect.height) / 2;
  }

  function captureWheels(root) {
    const saved = new Map();
    for (const wheel of root.querySelectorAll('[data-wheel]')) {
      saved.set(wheel.dataset.stage, {
        scrollTop: wheel.scrollTop,
        atBottom: wheel.scrollHeight - wheel.clientHeight - wheel.scrollTop <= 2,
      });
    }
    return saved;
  }

  // Position every wheel (latest event centered, or the scroll position the
  // user had before a live swap replaced the DOM) and hook its paint loop.
  function enhanceWheels(root, saved = null) {
    for (const wheel of root.querySelectorAll('[data-wheel]')) {
      if (!wheel.dataset.wheelReady) {
        wheel.dataset.wheelReady = '1';
        let raf = null;
        wheel.addEventListener('scroll', () => {
          if (raf !== null) return;
          raf = requestAnimationFrame(() => { raf = null; paintWheel(wheel); });
        }, { passive: true });
        // Drag-to-spin (mouse/pen): a plain scroll container only drags on
        // touch, so emulate the picker flick here. Touch keeps native
        // scrolling. A drag (or a click on an off-center row) inside the
        // stage link must not navigate away; clicking a row spins it to
        // the center band instead.
        let drag = null;
        let downRow = null;
        const settleOnRow = projected => {
          const row = wheel.querySelector('.wheel-row');
          // Layout height, not the transformed rect (rows are rotateX-painted).
          const rowH = row?.offsetHeight || 26;
          const max = wheel.scrollHeight - wheel.clientHeight;
          const target = Math.max(0, Math.min(max, Math.round(projected / rowH) * rowH));
          wheel.scrollTo({ top: target, behavior: 'smooth' });
        };
        const onDragMove = event => {
          if (!drag || event.pointerId !== drag.id) return;
          const dy = event.clientY - drag.startY;
          if (!drag.moved && Math.abs(dy) > 4) drag.moved = true;
          if (!drag.moved) return;
          wheel.scrollTop = drag.startTop - dy;
          const now = performance.now();
          const dt = now - drag.lastT;
          if (dt > 0) {
            drag.vel = (wheel.scrollTop - drag.lastTop) / dt;
            drag.lastTop = wheel.scrollTop;
            drag.lastT = now;
          }
        };
        const endDrag = (event, flick) => {
          if (!drag || event.pointerId !== drag.id) return;
          const { moved, vel } = drag;
          drag = null;
          wheel.classList.remove('is-dragging');
          window.removeEventListener('pointermove', onDragMove);
          window.removeEventListener('pointerup', onDragEnd);
          window.removeEventListener('pointercancel', onDragEnd);
          // Release momentum carries ~160 ms further, then snap settles
          // it onto the nearest row (aligned tops are row multiples).
          if (flick && moved) settleOnRow(wheel.scrollTop + Math.max(-104, Math.min(104, vel * 160)));
        };
        const onDragEnd = event => endDrag(event, event.type === 'pointerup');
        wheel.addEventListener('pointerdown', event => {
          wheel.dataset.scrollAtDown = String(wheel.scrollTop);
          downRow = event.target.closest?.('.wheel-row') || null;
          if (event.pointerType === 'touch' || (event.pointerType === 'mouse' && event.button !== 0)) return;
          drag = {
            id: event.pointerId,
            startY: event.clientY,
            startTop: wheel.scrollTop,
            lastTop: wheel.scrollTop,
            lastT: performance.now(),
            vel: 0,
            moved: false,
          };
          // Disable snap before the first move (mandatory snap would pull
          // every in-flight scrollTop back to a row) and stop the enclosing
          // link's native drag/selection from swallowing the gesture.
          wheel.classList.add('is-dragging');
          event.preventDefault();
          try { wheel.setPointerCapture(event.pointerId); } catch { /* already released */ }
          window.addEventListener('pointermove', onDragMove);
          window.addEventListener('pointerup', onDragEnd);
          window.addEventListener('pointercancel', onDragEnd);
        });
        wheel.addEventListener('dragstart', event => event.preventDefault());
        wheel.addEventListener('click', event => {
          if (Math.abs(wheel.scrollTop - Number(wheel.dataset.scrollAtDown || 0)) > 4) {
            event.preventDefault();
            event.stopPropagation();
            return;
          }
          const row = downRow;
          downRow = null;
          if (row && !row.classList.contains('is-centered')) {
            event.preventDefault();
            event.stopPropagation();
            settleOnRow(row.offsetTop + row.offsetHeight / 2 - wheel.clientHeight / 2);
          }
        }, { capture: true });
        window.addEventListener('resize', () => paintWheel(wheel));
      }
      const prior = saved?.get(wheel.dataset.stage);
      if (prior && !prior.atBottom) {
        wheel.scrollTop = prior.scrollTop;
      } else {
        centerRow(wheel, wheel.querySelector('.wheel-row.is-latest'));
      }
      paintWheel(wheel);
    }
  }

  // ---------- Live updates over SSE ----------
  // Index page: `/ui/events` pushes run-list snapshots; the page re-renders
  // the table/KPIs from them. Both pages: `/ui/runs/{id}/events` pushes a
  // normalized `change` per event batch, answered by refetching the run
  // page fragment (templates stay the single source of rendering truth).
  const TERMINAL_PILLS = ['status-completed', 'status-failed', 'status-cancelled'];
  let drawerRunId = null;
  let watchedRunId = null;
  let runSource = null;
  let refreshTimer = null;
  let refreshAbort = null;
  let refreshSeq = 0;
  let lastSnapshotRuns = null;

  const onIndex = Boolean(document.getElementById('runsTableBody'));

  function updateLiveIndicator(state) {
    const el = document.getElementById('liveStatus');
    if (!el) return;
    el.classList.toggle('is-live', state === 'live');
    el.classList.toggle('is-down', state !== 'live');
    const label = document.getElementById('liveLabel');
    if (label) {
      label.textContent = state === 'live' ? 'Live' : state === 'down' ? 'Reconnecting…' : 'Live updates off';
    }
  }

  function stopWatching() {
    runSource?.close();
    runSource = null;
    watchedRunId = null;
  }

  function watchRun(runId) {
    if (!runId || watchedRunId === runId) return;
    runSource?.close();
    watchedRunId = runId;
    const source = new EventSource(`/ui/runs/${runId}/events`);
    runSource = source;
    // On the index the indicator tracks the list stream (never closes);
    // standalone, it tracks this per-run stream.
    source.onopen = () => { if (!onIndex) updateLiveIndicator('live'); };
    source.onerror = () => { if (!onIndex) updateLiveIndicator('down'); };
    source.addEventListener('change', () => scheduleRefresh(runId));
    source.addEventListener('done', () => {
      scheduleRefresh(runId);
      if (runSource === source) {
        runSource = null;
        watchedRunId = null;
        if (!onIndex) updateLiveIndicator('off');
      }
      source.close();
    });
  }

  function scheduleRefresh(runId) {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => refreshRun(runId), 200);
  }

  async function refreshRun(runId) {
    const mine = ++refreshSeq;
    refreshAbort?.abort();
    const controller = new AbortController();
    refreshAbort = controller;
    try {
      const response = await fetch(`/ui/runs/${runId}`, { signal: controller.signal });
      if (!response.ok || mine !== refreshSeq) return;
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (mine !== refreshSeq) return;
      applyRunPage(page, runId);
    } catch {
      // Aborted, or a transient failure: the next `change` retries.
    }
  }

  function applyRunPage(page, runId) {
    const newLine = page.querySelector('[data-line]');
    const newDetails = page.getElementById('details');
    if (!newLine || !newDetails) return;
    const inDrawer = Boolean(drawer?.open && drawerRunId === runId);
    const standaloneDetails = document.getElementById('details');
    const isStandalone = Boolean(standaloneDetails && standaloneDetails.dataset.runId === runId);
    const inPipeline = workflow?.querySelector('[data-line]')?.dataset.line === runId;
    const target = inDrawer ? drawer : isStandalone ? standaloneDetails : null;
    if (!target && !inPipeline) return;

    // Preserve in-progress approval comment, active tab, and scroll across
    // the swap; the refetched page knows nothing of them.
    const savedWheels = captureWheels(workflow);
    if (target) for (const [stage, state] of captureWheels(target)) savedWheels.set(stage, state);
    const comment = target?.querySelector('#approval input[name="comment"]')?.value ?? '';
    const activeTab = target?.querySelector('.detail-tab.active')?.hash;
    const body = target?.querySelector('.detail-body');
    const scrollTop = body?.scrollTop ?? 0;
    const winY = window.scrollY;

    if (inPipeline || isStandalone) workflow.replaceChildren(newLine);
    if (target) {
      target.replaceChildren(...newDetails.children);
      const input = target.querySelector('#approval input[name="comment"]');
      if (input && comment) input.value = comment;
      showSection(target, activeTab || location.hash);
      const newBody = target.querySelector('.detail-body');
      if (newBody) newBody.scrollTop = scrollTop;
      if (isStandalone) window.scrollTo(0, winY);
    }

    if (inPipeline || isStandalone) enhanceWheels(workflow, savedWheels);
    if (target) enhanceWheels(target, savedWheels);
    const pill = newLine.querySelector('.pipeline-header .status-pill');
    if (pill && TERMINAL_PILLS.some(cls => pill.classList.contains(cls))) stopWatching();
    // The swap reset the indicator to its SSR state; reflect the stream.
    if (!onIndex) updateLiveIndicator(runSource ? 'live' : 'off');
  }

  if (!drawer) {
    const details = document.getElementById('details');
    if (!details) return;
    const update = () => {
      showSection(details, location.hash);
      if (location.hash && location.hash !== '#workflow') details.scrollIntoView();
    };
    update();
    window.addEventListener('hashchange', update);
    enhanceWheels(document);
    watchRun(details.dataset.runId);
    return;
  }

  let filter = 'all';
  function filterRows() {
    if (!search) return;
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    for (const row of runRows()) {
      const name = row.querySelector('.workflow-cell').textContent.toLowerCase();
      row.hidden = (filter !== 'all' && row.dataset.status !== filter) ||
        !(name.includes(query) || row.dataset.runId.includes(query));
      if (!row.hidden) visible++;
    }
    const emptyRow = document.getElementById('emptyRow');
    if (emptyRow) emptyRow.hidden = visible !== 0;
  }

  function setFilter(value) {
    filter = value;
    for (const button of filters) {
      const selected = button.dataset.filter === filter;
      button.classList.toggle('active', selected);
      button.setAttribute('aria-pressed', String(selected));
    }
    filterRows();
  }
  for (const button of filters) {
    button.addEventListener('click', () => setFilter(button.dataset.filter));
  }
  search?.addEventListener('input', filterRows);
  document.addEventListener('keydown', event => {
    if (event.key === '/' && !drawer.open && document.activeElement !== search) {
      event.preventDefault();
      search.focus();
    }
  });

  // Render one pushed snapshot: rebuild rows from text nodes only (snapshot
  // strings are data, never markup), restore selection, re-apply the
  // active search/filter, and refresh the watched run's pipeline when its
  // row actually changed.
  const INSPECT_ARROW = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/></svg>';
  function renderRuns(snapshot) {
    const tbody = document.getElementById('runsTableBody');
    if (!tbody) return;
    const setText = (id, value) => {
      const el = document.getElementById(id);
      if (el) el.textContent = value;
    };
    setText('kpiRuns', String(snapshot.total));
    setText('kpiSuccessRate', snapshot.success_rate);
    setText('kpiSpend', `$${snapshot.total_cost}`);
    setText('kpiRunning', String(snapshot.running));

    const selectedId = document.querySelector('tr[data-run-id].is-selected')?.dataset.runId ||
      workflow?.querySelector('[data-line]')?.dataset.line;
    const chosenId = snapshot.runs.some(run => run.id === selectedId) ? selectedId : snapshot.runs[0]?.id;
    const prevWatched = lastSnapshotRuns?.find(run => run.id === watchedRunId);
    const nextWatched = snapshot.runs.find(run => run.id === watchedRunId);

    const rows = snapshot.runs.map(run => {
      const tr = document.createElement('tr');
      tr.dataset.runId = run.id;
      tr.dataset.status = run.status_class;
      if (run.id === chosenId) tr.className = 'is-selected';

      const idCell = document.createElement('td');
      const inspect = document.createElement('a');
      inspect.className = 'run-id-link';
      inspect.href = `/ui/runs/${run.id}`;
      inspect.title = run.id;
      inspect.setAttribute('data-inspect', '');
      inspect.append(document.createTextNode(`${run.display_id} `));
      inspect.insertAdjacentHTML('beforeend', INSPECT_ARROW);
      idCell.append(inspect);

      const nameCell = document.createElement('td');
      nameCell.className = 'workflow-cell';
      const select = document.createElement('a');
      select.href = `/ui/runs/${run.id}#workflow`;
      select.title = 'Show workflow stages';
      select.setAttribute('data-select', '');
      select.textContent = run.workflow_name;
      nameCell.append(select);

      const statusCell = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = `status-pill status-${run.status_class}`;
      const dot = document.createElement('span');
      dot.className = 'status-dot';
      pill.append(dot, document.createTextNode(run.status_label));
      statusCell.append(pill);

      const costCell = document.createElement('td');
      costCell.className = 'cost-cell';
      costCell.textContent = `$${run.cost_usd}`;

      const createdCell = document.createElement('td');
      createdCell.className = 'created-cell';
      createdCell.textContent = run.created;

      tr.append(idCell, nameCell, statusCell, costCell, createdCell);
      return tr;
    });
    const emptyRow = document.createElement('tr');
    emptyRow.id = 'emptyRow';
    const emptyCell = document.createElement('td');
    emptyCell.colSpan = 5;
    emptyCell.className = 'empty-state';
    emptyCell.textContent = 'No workflow runs match your filter.';
    emptyRow.append(emptyCell);

    tbody.replaceChildren(...rows, emptyRow);
    lastSnapshotRuns = snapshot.runs;
    filterRows();
    if (watchedRunId && nextWatched &&
      (!prevWatched || prevWatched.status_class !== nextWatched.status_class ||
        prevWatched.cost_usd !== nextWatched.cost_usd)) {
      scheduleRefresh(watchedRunId);
    }
  }

  const listSource = new EventSource('/ui/events');
  listSource.onopen = () => updateLiveIndicator('live');
  listSource.onerror = () => updateLiveIndicator('down');
  listSource.addEventListener('runs', event => {
    try {
      renderRuns(JSON.parse(event.data));
    } catch {
      // Malformed snapshot: keep the SSR table; the next push resyncs.
    }
  });
  watchRun(workflow?.querySelector('[data-line]')?.dataset.line);
  enhanceWheels(document);

  drawer.addEventListener('close', () => {
    drawerRunId = null;
    drawer.replaceChildren();
    watchRun(workflow?.querySelector('[data-line]')?.dataset.line);
  });
  // Select one run at a time. A slower, earlier response must never replace a newer selection.
  let request;
  async function select(row, link) {
    request?.abort();
    const controller = new AbortController();
    request = controller;
    const path = row ? `/ui/runs/${row.dataset.runId}` : link.pathname;
    const inspect = Boolean(link?.hasAttribute('data-inspect'));
    workflow.setAttribute('aria-busy', 'true');
    try {
      const response = await fetch(inspect ? path : `${path}/pipeline`, { signal: controller.signal });
      if (!response.ok) throw new Error(response.statusText);
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (controller.signal.aborted) return;
      const line = page.querySelector('[data-line]');
      if (!line) throw new Error('Missing pipeline');
      // Keep the original trigger in place so closing the inspector restores focus.
      if (row) workflow.replaceChildren(line);
      for (const candidate of runRows()) {
        candidate.classList.toggle('is-selected', candidate.dataset.runId === line.dataset.line);
      }
      enhanceWheels(workflow);
      if (inspect) {
        drawerRunId = line.dataset.line;
        drawer.replaceChildren(...page.getElementById('details').children);
        showSection(drawer, link.hash);
        drawer.showModal();
        enhanceWheels(drawer);
      } else {
        workflow.scrollIntoView({ block: 'nearest' });
      }
      watchRun(line.dataset.line);
    } catch (error) {
      if (!controller.signal.aborted) location.assign(link?.href || path);
    } finally {
      if (!controller.signal.aborted) workflow.removeAttribute('aria-busy');
    }
  }

  document.addEventListener('click', event => {
    if (event.button || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    const link = event.target.closest('a');
    if (drawer.open) {
      if (link?.matches('.detail-tabs .detail-tab')) {
        event.preventDefault();
        showSection(drawer, link.hash);
      } else if (link?.matches('.close-btn') || (event.target === drawer && event.clientX < drawer.getBoundingClientRect().left)) {
        event.preventDefault();
        drawer.close();
      }
      return;
    }
    const row = event.target.closest('tr[data-run-id]');
    if (row || link?.matches('[data-inspect]')) {
      event.preventDefault();
      select(row, link);
    }
  });
})();
