(() => {
  'use strict';

  const workflow = document.getElementById('workflow');
  const drawer = document.querySelector('dialog');

  // Highlight the nav entry for the page actually being shown.
  const navPage = location.pathname.startsWith('/ui/workflows') ? '/ui/workflows' : '/ui';
  for (const item of document.querySelectorAll('.nav-item')) {
    item.classList.toggle('active', item.getAttribute('href') === navPage);
  }
  const rows = document.querySelectorAll('tr[data-run-id]');
  const search = document.getElementById('searchInput');
  const filters = document.querySelectorAll('[data-filter]');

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

  if (!drawer) {
    const details = document.getElementById('details');
    if (!details) return;
    const update = () => {
      showSection(details, location.hash);
      if (location.hash && location.hash !== '#workflow') details.scrollIntoView();
    };
    update();
    window.addEventListener('hashchange', update);
    return;
  }

  drawer.addEventListener('close', () => drawer.replaceChildren());
  let filter = 'all';
  function filterRows() {
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
      const name = row.querySelector('.workflow-cell').textContent.toLowerCase();
      row.hidden = (filter !== 'all' && row.dataset.status !== filter) ||
        !(name.includes(query) || row.dataset.runId.includes(query));
      if (!row.hidden) visible++;
    }
    document.getElementById('emptyRow').hidden = visible !== 0;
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
  search.addEventListener('input', filterRows);
  document.addEventListener('keydown', event => {
    if (event.key === '/' && !drawer.open && document.activeElement !== search) {
      event.preventDefault();
      search.focus();
    }
  });
  function approvals() {
    search.value = '';
    setFilter('waiting');
    search.scrollIntoView({ block: 'nearest' });
  }
  // Only intercept on the runs page, which owns the search/filter UI; elsewhere
  // (e.g. /ui/workflows) the link must navigate to /ui#approvals normally.
  if (search) {
    document.querySelector('a[href="/ui#approvals"]').addEventListener('click', event => {
      event.preventDefault();
      approvals();
    });
    if (location.hash === '#approvals') approvals();
  }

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
      for (const candidate of rows) {
        candidate.classList.toggle('is-selected', candidate.dataset.runId === line.dataset.line);
      }
      if (inspect) {
        drawer.replaceChildren(...page.getElementById('details').children);
        showSection(drawer, link.hash);
        drawer.showModal();
      } else {
        workflow.scrollIntoView({ block: 'nearest' });
      }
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
