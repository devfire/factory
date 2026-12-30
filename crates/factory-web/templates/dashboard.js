(() => {
  'use strict';

  const workflow = document.getElementById('workflow');
  const drawer = document.querySelector('dialog.detail-screen');
  const artifactDialog = document.getElementById('artifactDialog');
  const artifactTitle = document.getElementById('artifactTitle');
  const artifactBody = document.getElementById('artifactBody');
  let artifactAbort = null;

  async function openArtifact(link) {
    // A new open supersedes any in-flight fetch: abort it so its response
    // cannot overwrite the artifact the user opened after it (#330 §2).
    artifactAbort?.abort();
    artifactAbort = new AbortController();
    const { signal } = artifactAbort;
    artifactTitle.textContent = link.dataset.title || 'Artifact';
    const loading = document.createElement('p');
    loading.className = 'empty-state';
    loading.textContent = 'Loading artifact…';
    artifactBody.replaceChildren(loading);
    if (!artifactDialog.open) artifactDialog.showModal();
    try {
      const response = await fetch(link.href, { signal });
      if (!response.ok) throw new Error(response.statusText);
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (signal.aborted) return;
      const content = page.getElementById('artifactContent');
      if (!content) throw new Error('Artifact preview was empty');
      artifactTitle.textContent = content.dataset.title || artifactTitle.textContent;
      artifactBody.replaceChildren(content);
    } catch (error) {
      if (error.name === 'AbortError') return;
      const message = document.createElement('p');
      message.className = 'error-message';
      message.textContent = `Could not load artifact: ${error.message}`;
      artifactBody.replaceChildren(message);
    }
  }

  artifactDialog.addEventListener('close', () => artifactAbort?.abort());

  document.addEventListener('click', event => {
    const link = event.target.closest?.('a[data-artifact]');
    if (link && !event.button && !event.ctrlKey && !event.metaKey && !event.altKey && !event.shiftKey) {
      event.preventDefault();
      openArtifact(link);
    } else if (event.target.closest?.('[data-close-artifact]')) {
      event.preventDefault();
      artifactDialog.close();
    }
  });
  artifactDialog.addEventListener('click', event => {
    if (event.target === artifactDialog) artifactDialog.close();
  });

  // Highlight the nav entry whose path most specifically contains this page;
  // pages without an entry of their own (`/ui/runs/…`) fall under `/ui`.
  let activeNav = null;
  for (const item of document.querySelectorAll('.nav-item')) {
    const contains = `${location.pathname}/`.startsWith(`${item.pathname}/`);
    if (contains && item.pathname.length > (activeNav?.pathname.length ?? 0)) activeNav = item;
  }
  activeNav?.classList.add('active');

  // Destructive forms name their consequences before they are sent.
  document.addEventListener('submit', event => {
    const message = event.target.dataset.confirm;
    if (message && !window.confirm(message)) event.preventDefault();
  });

  // Narrow the pickable repositories as the user types. Hidden rows stay
  // checked and are still submitted.
  const repoSearch = document.getElementById('repoSearch');
  function filterRepos() {
    const query = repoSearch.value.trim().toLowerCase();
    let visible = 0;
    for (const row of document.querySelectorAll('tr[data-repo]')) {
      row.hidden = !row.dataset.repo.toLowerCase().includes(query);
      if (!row.hidden) visible++;
    }
    document.getElementById('repoNoMatch').hidden = visible !== 0;
  }
  if (repoSearch) {
    repoSearch.addEventListener('input', filterRepos);
    // Enter would submit the register form around the field.
    repoSearch.addEventListener('keydown', event => {
      if (event.key === 'Enter') event.preventDefault();
    });
    filterRepos(); // the browser may restore the query on back-navigation
  }
  const search = document.getElementById('searchInput');
  const filters = document.querySelectorAll('[data-filter]');
  const runRows = () => document.querySelectorAll('tr[data-run-id]');

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function appendJson(parent, key, value) {
    const row = element('div', 'llm-fact');
    if (key) row.append(element('strong', '', key.replaceAll('_', ' ')));
    const group = value && typeof value === 'object' ? element('div', 'llm-json-group') : row;
    if (group !== row) for (const [k, v] of Object.entries(value)) appendJson(group, k, v);
    row.append(group === row ? element('span', '', String(value)) : group);
    parent.append(row);
  }

  function outputMessages(parsed) {
    if (Array.isArray(parsed?.structured_output?.messages)) return parsed.structured_output.messages;
    if (typeof parsed?.stdout !== 'string') return [];
    for (const candidate of [parsed.stdout, ...parsed.stdout.split('\n').reverse()]) {
      try {
        const value = JSON.parse(candidate);
        if (Array.isArray(value?.messages)) return value.messages;
      } catch { continue; }
    }
    return [];
  }

  function renderLlmOutput(output) {
    const raw = output.textContent;
    let parsed;
    try { parsed = JSON.parse(raw); } catch { return; }
    const messages = outputMessages(parsed);
    // Repeated summaries ('Thinking', tool calls) are told apart by position
    // within this one visit's output; detailsKey adds the visit itself.
    let blockIndex = 0;
    const transcript = element('div', 'llm-transcript');
    if (!Array.isArray(messages) || !messages.length) {
      appendJson(transcript, '', parsed);
    } else for (const message of messages) {
      const role = String(message?.role || 'message');
      const tone = role === 'assistant' ? 'assistant' : role === 'user' ? 'user' : role === 'toolResult' ? 'tool' : 'other';
      const article = element('article', `llm-message llm-${tone}`);
      const header = element('header', 'llm-message-header');
      const label = role === 'toolResult' ? 'Tool result' : role.charAt(0).toUpperCase() + role.slice(1);
      header.append(element('strong', '', label));
      const meta = [message?.model, message?.provider, message?.stopReason, message?.usage?.totalTokens ? `${message.usage.totalTokens} tokens` : ''].filter(Boolean).join(' · ');
      if (meta) header.append(element('span', '', meta));
      article.append(header);
      const contents = Array.isArray(message?.content) ? message.content : typeof message?.content === 'string' ? [{ type: 'text', text: message.content }] : [];
      for (const item of contents) {
        const type = String(item?.type || 'data');
        if (type === 'text' || type === 'thinking') {
          const text = String(item?.thinking ?? item?.text ?? '');
          if (type === 'thinking' && !text) continue;
          const block = element(type === 'thinking' ? 'details' : 'div', type === 'thinking' ? 'llm-thinking' : 'llm-text');
          if (type === 'thinking') { block.dataset.key = `llm:${blockIndex++}`; block.append(element('summary', '', 'Thinking')); }
          block.append(element('div', 'llm-text', text));
          article.append(block);
        } else {
          const details = element('details', 'llm-tool');
          details.dataset.key = `llm:${blockIndex++}`;
          const label = type === 'toolCall' ? `Tool call · ${item?.name || 'unknown'}` : type;
          details.append(element('summary', '', label));
          const value = type === 'toolCall' ? item?.arguments ?? item : item;
          details.append(element('pre', 'json-block', JSON.stringify(value, null, 2) || ''));
          article.append(details);
        }
      }
      transcript.append(article);
    }
    const rawToggle = element('details', 'llm-raw');
    rawToggle.dataset.key = `llm:${blockIndex++}`;
    rawToggle.append(element('summary', '', 'Raw output JSON'));
    rawToggle.append(element('pre', 'json-block', raw));
    output.replaceChildren(transcript, rawToggle);
    output.dataset.rendered = '1';
  }

  function showSection(root, hash) {
    root.dataset.section = hash;
    let stage = '';
    if (hash.startsWith('#stage-')) {
      try { stage = decodeURIComponent(hash.slice(7)); } catch { stage = hash.slice(7); }
    }
    const tabs = root.querySelectorAll('.detail-tab');
    const active = Array.from(tabs).find(tab => tab.hash === hash)?.hash ||
      (root.querySelector('#approval form') ? '#approval' : '#plan');
    for (const tab of tabs) {
      const current = !stage && tab.hash === active;
      tab.classList.toggle('active', current);
      tab.setAttribute('aria-current', String(current));
      const panel = root.querySelector(tab.hash);
      if (panel) panel.hidden = true;
    }
    if (!stage) {
      const panel = root.querySelector(active);
      if (panel) panel.hidden = false;
    }
    let count = 0;
    for (const panel of root.querySelectorAll('.step-panel[data-step]')) {
      const current = Boolean(stage && panel.dataset.step === stage);
      panel.hidden = !current;
      if (current) count += panel.querySelectorAll('.step-visit').length;
    }
    // Deferred: a drawer is opened just after its first section is chosen.
    queueMicrotask(syncOutput);
    queueMicrotask(syncTrace);
    const step = root.querySelector('#step');
    if (step) step.hidden = !stage;
    const empty = root.querySelector('#stepEmpty');
    if (empty) empty.hidden = !stage || count > 0;
    const title = root.querySelector('#stepTitle');
    if (title) title.textContent = stage ? `${stage} · ${count} recorded ${count === 1 ? 'visit' : 'visits'}` : '';
    for (const output of root.querySelectorAll('.step-panel:not([hidden]) [data-llm-output]:not([data-rendered])')) {
      renderLlmOutput(output);
    }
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

  // A live swap replaces DOM nodes, which drops keyboard focus, the caret
  // and the open state of <details> (#330 §1). Record both before the swap
  // so the fresh nodes can be found and restored afterwards.
  function detailsKey(node) {
    const panel = node.closest('.step-panel');
    const visit = node.closest('.step-visit');
    // A summary whose text changes with a live update names itself instead.
    const summary = node.dataset.key ?? (node.querySelector('summary')?.textContent.trim().replace(/\s+/g, ' ') || '');
    return `${panel?.dataset.step ?? ''}::${visit?.dataset.task ?? ''}::${summary}`;
  }
  function needsValueMatch(el) {
    if (!el) return false;
    if (el.tagName === 'BUTTON') return true;
    if (el.tagName === 'INPUT') {
      const type = (el.type || '').toLowerCase();
      return type === 'radio' || type === 'checkbox' || type === 'submit' || type === 'button' || type === 'reset' || type === 'image';
    }
    return false;
  }
  function isSubmitControl(el) {
    if (!el) return false;
    const type = (el.type || '').toLowerCase();
    return (el.tagName === 'BUTTON' && type === 'submit')
      || (el.tagName === 'INPUT' && (type === 'submit' || type === 'image'));
  }
  function captureSwapState(roots) {
    // Every section seen, open or closed: a section the user closed must
    // stay closed, not come back open from the server render (#481).
    const details = new Map();
    for (const root of roots) if (root) for (const node of root.querySelectorAll('details')) details.set(detailsKey(node), node.open);
    const active = document.activeElement;
    let focus = null;
    if (active && roots.some(root => root?.contains(active))) {
      focus = {
        id: active.id || null,
        tag: active.tagName || null,
        type: (active.type || '').toLowerCase() || null,
        name: active.name || null,
        value: needsValueMatch(active) ? (active.value ?? '') : null,
        href: active.getAttribute?.('href') || null,
        // Most form buttons have no id/name: the form's action plus the
        // button's own label is what tells them apart (#483).
        formAction: active.closest?.('form')?.getAttribute('action') || null,
        label: (active.getAttribute?.('aria-label') || active.textContent || '').trim().replace(/\s+/g, ' ') || null,
        details: active.closest?.('details') ? detailsKey(active.closest('details')) : null,
        summary: active.tagName === 'SUMMARY',
        start: active.selectionStart ?? null, end: active.selectionEnd ?? null,
      };
    }
    return { details, focus };
  }
  function restoreSwapState(roots, state) {
    if (!state) return;
    for (const root of roots) if (root) for (const node of root.querySelectorAll('details')) {
      const key = detailsKey(node);
      if (state.details.has(key)) node.open = state.details.get(key);
    }
    const { focus } = state;
    if (!focus) return;
    const liveRoots = roots.filter(Boolean);
    const find = sel => liveRoots.map(root => root.querySelector(sel)).find(Boolean);
    const findAll = sel => liveRoots.flatMap(root => [...root.querySelectorAll(sel)]);
    let el = focus.id ? find(`#${CSS.escape(focus.id)}`) : null;
    if (!el && focus.name) {
      const matches = findAll(`[name="${CSS.escape(focus.name)}"]`).filter(candidate => {
        if (focus.tag && candidate.tagName !== focus.tag) return false;
        if (focus.type && (candidate.type || '').toLowerCase() !== focus.type) return false;
        if (focus.value !== null && (candidate.value ?? '') !== focus.value) return false;
        return true;
      });
      if (matches.length === 1 || (matches.length > 1 && !isSubmitControl(matches[0]))) {
        el = matches[0];
      }
    }
    if (!el && focus.href) el = find(`[href="${CSS.escape(focus.href)}"]`);
    let matchedByLabel = false;
    if (!el && focus.formAction && focus.label) {
      const matches = findAll('button, input').filter(candidate => {
        if (focus.tag && candidate.tagName !== focus.tag) return false;
        if (focus.type && (candidate.type || '').toLowerCase() !== focus.type) return false;
        if ((candidate.closest?.('form')?.getAttribute('action') || null) !== focus.formAction) return false;
        const label = (candidate.getAttribute?.('aria-label') || candidate.textContent || '').trim().replace(/\s+/g, ' ');
        return label === focus.label;
      });
      if (matches.length === 1) { el = matches[0]; matchedByLabel = true; }
    }
    if (!el && focus.details) {
      const node = liveRoots.flatMap(root => [...root.querySelectorAll('details')]).find(n => detailsKey(n) === focus.details);
      el = focus.summary ? node?.querySelector('summary') : node;
    }
    if (!el) return;
    // Never move focus onto a submit control without an exact match (#375).
    if (isSubmitControl(el) && !matchedByLabel && (!focus.id || el.id !== focus.id) && (focus.value === null || (el.value ?? '') !== focus.value)) {
      return;
    }
    el.focus({ preventScroll: true });
    if (focus.start != null && 'setSelectionRange' in el) { try { el.setSelectionRange(focus.start, focus.end); } catch { /* not a text control */ } }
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

  // One listener for the page: live updates keep replacing the wheels, and a
  // listener per wheel would keep every replaced one alive.
  window.addEventListener('resize', () => {
    for (const wheel of document.querySelectorAll('[data-wheel]')) paintWheel(wheel);
  });

  // ---------- 2D FSM canvas: fit-to-width, steady animation, drag-to-rearrange ----------
  const fsmSavedLayouts = new Map();

  function loadSavedLayout(key) {
    if (!key) return null;
    if (fsmSavedLayouts.has(key)) return fsmSavedLayouts.get(key);
    try {
      const raw = sessionStorage.getItem(`factory:fsm-pos:${key}`);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          fsmSavedLayouts.set(key, parsed);
          return parsed;
        }
      }
    } catch { /* ignore storage errors */ }
    return null;
  }

  function saveLayout(key, map) {
    if (!key) return;
    fsmSavedLayouts.set(key, map);
    try {
      if (map && Object.keys(map).length) {
        sessionStorage.setItem(`factory:fsm-pos:${key}`, JSON.stringify(map));
      } else {
        sessionStorage.removeItem(`factory:fsm-pos:${key}`);
      }
    } catch { /* ignore storage errors */ }
  }

  function fitFsmCanvas(wrap) {
    const vp = wrap.querySelector('.fsm-viewport');
    if (!vp) return;
    const w = Number(vp.dataset.width) || 1;
    const h = Number(vp.dataset.height) || 1;
    const avail = wrap.clientWidth;
    if (!avail) return;
    const scale = Math.min(1, avail / w);
    vp.dataset.scale = String(scale);
    vp.style.position = 'absolute';
    vp.style.top = '0';
    vp.style.left = `${Math.max(0, (avail - w * scale) / 2)}px`;
    vp.style.transform = `scale(${scale.toFixed(4)})`;
    wrap.style.height = `${Math.ceil(h * scale)}px`;
  }

  function routeDraggedEdge(a, b, isBack) {
    const acx = a.x + a.w / 2, acy = a.y + a.h / 2;
    const bcx = b.x + b.w / 2, bcy = b.y + b.h / 2;
    const dx = bcx - acx, dy = bcy - acy;
    let x1, y1, cx1, cy1, cx2, cy2, x2, y2;

    if (isBack && dx <= 0) {
      if (acy > bcy + 20) {
        x1 = a.x; y1 = acy;
        x2 = bcx; y2 = b.y + b.h;
        cx1 = x2 + 24; cy1 = y1;
        cx2 = x2; cy2 = y1 - 36;
      } else {
        const ch = Math.max(a.y + a.h, b.y + b.h) + 44;
        x1 = acx; y1 = a.y + a.h;
        x2 = bcx; y2 = b.y + b.h;
        cx1 = x1; cy1 = ch;
        cx2 = x2; cy2 = ch;
      }
    } else if (Math.abs(dx) >= Math.abs(dy) * 0.85) {
      if (dx >= 0) {
        x1 = a.x + a.w; y1 = acy;
        x2 = b.x; y2 = bcy;
      } else {
        x1 = a.x; y1 = acy;
        x2 = b.x + b.w; y2 = bcy;
      }
      const bend = Math.max(36, Math.abs(x2 - x1) * 0.45);
      cx1 = dx >= 0 ? x1 + bend : x1 - bend; cy1 = y1;
      cx2 = dx >= 0 ? x2 - bend : x2 + bend; cy2 = y2;
    } else {
      if (dy >= 0) {
        x1 = acx; y1 = a.y + a.h;
        x2 = bcx; y2 = b.y;
      } else {
        x1 = acx; y1 = a.y;
        x2 = bcx; y2 = b.y + b.h;
      }
      const bend = Math.max(30, Math.abs(y2 - y1) * 0.45);
      cx1 = x1; cy1 = dy >= 0 ? y1 + bend : y1 - bend;
      cx2 = x2; cy2 = dy >= 0 ? y2 - bend : y2 + bend;
    }

    const d = `M ${Math.round(x1)} ${Math.round(y1)} C ${Math.round(cx1)} ${Math.round(cy1)}, ${Math.round(cx2)} ${Math.round(cy2)}, ${Math.round(x2)} ${Math.round(y2)}`;
    const lx = Math.round(0.125 * x1 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x2);
    const ly = Math.round(0.125 * y1 + 0.375 * cy1 + 0.375 * cy2 + 0.125 * y2);
    return { d, lx, ly };
  }

  function updateIncidentEdges(vp, nodeMap, movedName) {
    for (const path of vp.querySelectorAll('[data-edge-path]')) {
      const from = path.dataset.from, to = path.dataset.to;
      if (movedName && from !== movedName && to !== movedName) continue;
      const a = nodeMap.get(from), b = nodeMap.get(to);
      if (!a || !b) continue;
      const routed = routeDraggedEdge(a, b, path.dataset.back === '1');
      path.setAttribute('d', routed.d);
    }
    for (const pill of vp.querySelectorAll('[data-edge-label]')) {
      const from = pill.dataset.from, to = pill.dataset.to;
      if (movedName && from !== movedName && to !== movedName) continue;
      const a = nodeMap.get(from), b = nodeMap.get(to);
      if (!a || !b) continue;
      const routed = routeDraggedEdge(a, b, pill.dataset.back === '1');
      pill.style.left = `${routed.lx}px`;
      pill.style.top = `${routed.ly}px`;
    }
  }

  function updateCanvasBounds(wrap, vp, nodeMap) {
    let maxW = Number(vp.dataset.baseWidth) || Number(vp.dataset.width) || 1;
    let maxH = Number(vp.dataset.baseHeight) || Number(vp.dataset.height) || 1;
    for (const r of nodeMap.values()) {
      maxW = Math.max(maxW, r.x + r.w + 24);
      maxH = Math.max(maxH, r.y + r.h + 24);
    }
    vp.dataset.width = String(maxW);
    vp.dataset.height = String(maxH);
    vp.style.width = `${maxW}px`;
    vp.style.height = `${maxH}px`;
    const svgEl = vp.querySelector('.fsm-edges');
    if (svgEl) {
      svgEl.setAttribute('viewBox', `0 0 ${maxW} ${maxH}`);
      svgEl.setAttribute('width', String(maxW));
      svgEl.setAttribute('height', String(maxH));
      const grad = svgEl.querySelector('linearGradient');
      if (grad) grad.setAttribute('x2', String(maxW));
    }
    fitFsmCanvas(wrap);
  }

  function enhanceFsmCanvases(root) {
    // Sync active dash animations to wall-clock phase so SSE swaps never stutter.
    const now = Date.now();
    for (const path of root.querySelectorAll('[data-steady-anim]')) {
      const period = Number(path.dataset.steadyAnim) || 700;
      path.style.animationDelay = `-${now % period}ms`;
    }

    for (const wrap of root.querySelectorAll('[data-fsm-fit]')) {
      const vp = wrap.querySelector('.fsm-viewport');
      if (!vp) continue;
      if (!vp.dataset.baseWidth) {
        vp.dataset.baseWidth = vp.dataset.width;
        vp.dataset.baseHeight = vp.dataset.height;
      }

      const bay = wrap.closest('.pipeline-bay');
      const resetBtn = bay?.querySelector('[data-fsm-reset]');
      const key = wrap.dataset.fsmKey || '';
      const nodeMap = new Map();

      // Snapshot original server-computed geometry for Reset layout.
      for (const node of vp.querySelectorAll('.fsm-node[data-node]')) {
        if (!node.dataset.baseX) {
          node.dataset.baseX = node.dataset.x;
          node.dataset.baseY = node.dataset.y;
        }
        nodeMap.set(node.dataset.node, {
          x: Number(node.dataset.x),
          y: Number(node.dataset.y),
          w: Number(node.dataset.w),
          h: Number(node.dataset.h),
        });
      }
      for (const path of vp.querySelectorAll('[data-edge-path]')) {
        if (!path.dataset.baseD) path.dataset.baseD = path.getAttribute('d') || '';
      }
      for (const pill of vp.querySelectorAll('[data-edge-label]')) {
        if (!pill.dataset.baseLeft) {
          pill.dataset.baseLeft = pill.style.left;
          pill.dataset.baseTop = pill.style.top;
        }
      }

      // Restore any user-dragged positions for this workflow across SSE refreshes.
      const saved = loadSavedLayout(key);
      let hasCustom = false;
      if (saved) {
        for (const node of vp.querySelectorAll('.fsm-node[data-node]')) {
          const pos = saved[node.dataset.node];
          if (!pos || typeof pos.x !== 'number' || typeof pos.y !== 'number') continue;
          const rect = nodeMap.get(node.dataset.node);
          if (!rect) continue;
          rect.x = pos.x;
          rect.y = pos.y;
          node.dataset.x = String(pos.x);
          node.dataset.y = String(pos.y);
          node.style.left = `${pos.x}px`;
          node.style.top = `${pos.y}px`;
          hasCustom = true;
        }
        if (hasCustom) {
          updateIncidentEdges(vp, nodeMap, null);
          updateCanvasBounds(wrap, vp, nodeMap);
        }
      }
      if (resetBtn) resetBtn.hidden = !hasCustom;

      if (!wrap.dataset.fsmReady) {
        wrap.dataset.fsmReady = '1';
        new ResizeObserver(() => fitFsmCanvas(wrap)).observe(wrap);

        if (resetBtn) {
          resetBtn.addEventListener('click', () => {
            saveLayout(key, null);
            for (const node of vp.querySelectorAll('.fsm-node[data-node]')) {
              const bx = Number(node.dataset.baseX);
              const by = Number(node.dataset.baseY);
              node.dataset.x = String(bx);
              node.dataset.y = String(by);
              node.style.left = `${bx}px`;
              node.style.top = `${by}px`;
              const rect = nodeMap.get(node.dataset.node);
              if (rect) { rect.x = bx; rect.y = by; }
            }
            for (const path of vp.querySelectorAll('[data-edge-path]')) {
              if (path.dataset.baseD) path.setAttribute('d', path.dataset.baseD);
            }
            for (const pill of vp.querySelectorAll('[data-edge-label]')) {
              if (pill.dataset.baseLeft) {
                pill.style.left = pill.dataset.baseLeft;
                pill.style.top = pill.dataset.baseTop;
              }
            }
            updateCanvasBounds(wrap, vp, nodeMap);
            resetBtn.hidden = true;
          });
        }

        for (const node of vp.querySelectorAll('.fsm-node[data-node]')) {
          node.addEventListener('dragstart', e => e.preventDefault());
          node.addEventListener('click', e => {
            if (node.dataset.justDragged === '1') {
              delete node.dataset.justDragged;
              e.preventDefault();
              e.stopPropagation();
            }
          }, { capture: true });

          node.addEventListener('pointerdown', ev => {
            if (ev.target.closest?.('[data-wheel]')) return;
            if (ev.pointerType === 'mouse' && ev.button !== 0) return;
            const name = node.dataset.node;
            const rect = nodeMap.get(name);
            if (!rect) return;
            const startX = ev.clientX, startY = ev.clientY;
            const origX = rect.x, origY = rect.y;
            let moved = false;

            const onMove = e => {
              const scale = Number(vp.dataset.scale) || 1;
              const dx = e.clientX - startX;
              const dy = e.clientY - startY;
              if (!moved && Math.hypot(dx, dy) > 4) {
                moved = true;
                node.classList.add('is-dragging');
                try { node.setPointerCapture(ev.pointerId); } catch { /* already released */ }
              }
              if (!moved) return;
              const nx = Math.max(8, Math.round(origX + dx / scale));
              const ny = Math.max(8, Math.round(origY + dy / scale));
              rect.x = nx;
              rect.y = ny;
              node.dataset.x = String(nx);
              node.dataset.y = String(ny);
              node.style.left = `${nx}px`;
              node.style.top = `${ny}px`;
              updateIncidentEdges(vp, nodeMap, name);
            };

            const onUp = () => {
              window.removeEventListener('pointermove', onMove);
              window.removeEventListener('pointerup', onUp);
              window.removeEventListener('pointercancel', onUp);
              if (!moved) return;
              node.classList.remove('is-dragging');
              node.dataset.justDragged = '1';
              setTimeout(() => { delete node.dataset.justDragged; }, 80);
              const nextSaved = { ...(loadSavedLayout(key) || {}), [name]: { x: rect.x, y: rect.y } };
              saveLayout(key, nextSaved);
              // A live swap mid-drag replaced this node with a fresh one
              // showing the previously saved position; re-applying the
              // layout puts the just-dropped position on the live node (#484).
              enhanceFsmCanvases(document);
              if (resetBtn) resetBtn.hidden = false;
              updateCanvasBounds(wrap, vp, nodeMap);
            };

            window.addEventListener('pointermove', onMove);
            window.addEventListener('pointerup', onUp);
            window.addEventListener('pointercancel', onUp);
          });
        }
      }

      fitFsmCanvas(wrap);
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
  // The seq of the last run-events batch seen; a reopened stream resumes
  // from there instead of replaying the whole run (#395).
  let runSeq = 0;
  let refreshTimer = null;
  let refreshAbort = null;
  let refreshSeq = 0;
  let lastSnapshotRuns = null;
  // Browsers allow about six HTTP/1.1 connections per host, shared by all
  // tabs: a hidden tab must not hold its live streams forever (#395). While
  // hidden every stream below is closed; becoming visible reopens them from
  // the last event sequence they consumed.
  let listSource = null;
  let workflowsSource = null;
  let liveSource = null;
  let suspended = false;
  const liveRegions = Array.from(document.querySelectorAll('[data-live]'));

  const onIndex = Boolean(document.getElementById('runsTableBody'));

  // States: live, down (the browser is retrying), off (the run finished) and
  // stopped (nothing will retry; only a reload, which shows sign-in when the
  // session has expired, gets fresh data).
  function updateLiveIndicator(state) {
    const el = document.getElementById('liveStatus');
    // Unchanged states are left alone so a focused reload button survives.
    if (!el || el.dataset.state === state) return;
    el.dataset.state = state;
    el.classList.toggle('is-live', state === 'live');
    el.classList.toggle('is-down', state !== 'live');
    const label = document.getElementById('liveLabel');
    if (!label) return;
    if (state === 'stopped') {
      const reload = element('button', 'btn btn-ghost', 'Reload or sign in');
      reload.type = 'button';
      reload.addEventListener('click', () => location.reload());
      label.replaceChildren('Updates stopped ', reload);
    } else {
      label.textContent = state === 'live' ? 'Live' : state === 'down' ? 'Reconnecting…' : 'Live updates off';
    }
  }

  // EventSource gives up for good (CLOSED) on a non-200 response, such as an
  // expired session; after any other error it reconnects by itself.
  const errorState = source => source.readyState === EventSource.CLOSED ? 'stopped' : 'down';

  // The seq a run-events frame carries; undefined when it is malformed, in
  // which case the resume cursor simply stays where it was.
  function seqOf(event) {
    try {
      const seq = JSON.parse(event.data).seq;
      return typeof seq === 'number' ? seq : undefined;
    } catch {
      return undefined;
    }
  }

  function suspendStreams() {
    if (suspended) return;
    suspended = true;
    cancelRefresh();
    for (const source of [runSource, outputSource, traceSource, listSource, workflowsSource, liveSource]) {
      source?.close();
    }
    runSource = outputSource = traceSource = listSource = workflowsSource = liveSource = null;
  }

  function resumeStreams() {
    if (!suspended || document.hidden) return;
    suspended = false;
    if (watchedRunId) watchRun(watchedRunId);
    syncOutput();
    syncTrace();
    openListStream();
    openWorkflowsStream();
    openLiveStream();
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) suspendStreams();
    else resumeStreams();
  });
  // Leaving for good releases the server quotas right away; back-navigation
  // from the page cache resumes only a suspended page (not a fresh load).
  window.addEventListener('pagehide', suspendStreams);
  window.addEventListener('pageshow', resumeStreams);

  function stopWatching() {
    runSource?.close();
    runSource = null;
    watchedRunId = null;
  }

  function watchRun(runId) {
    if (!runId || (watchedRunId === runId && runSource && runSource.readyState !== EventSource.CLOSED)) return;
    runSource?.close();
    cancelRefresh();
    // Following another run again starts from its beginning; resuming the
    // same one continues where the last batch left off (#395).
    if (watchedRunId !== runId) runSeq = 0;
    watchedRunId = runId;
    const source = new EventSource(`/ui/runs/${runId}/events?after_seq=${runSeq}`);
    runSource = source;
    // On the index the indicator tracks the list stream (never closes);
    // standalone, it tracks this per-run stream.
    source.onopen = () => { if (!onIndex) updateLiveIndicator('live'); };
    source.onerror = () => {
      const state = errorState(source);
      if (!onIndex || state === 'stopped') updateLiveIndicator(state);
    };
    source.addEventListener('change', event => {
      runSeq = seqOf(event) ?? runSeq;
      scheduleRefresh(runId);
    });
    source.addEventListener('done', event => {
      runSeq = seqOf(event) ?? runSeq;
      scheduleRefresh(runId);
      if (runSource === source) {
        runSource = null;
        watchedRunId = null;
        if (!onIndex) updateLiveIndicator('off');
      }
      source.close();
    });
  }

  // Backoff for a failed refresh. After `done` no further `change` arrives,
  // so these retries are what gets the final state onto the page.
  const REFRESH_RETRY_MS = [500, 1000, 2000, 4000, 8000];

  function scheduleRefresh(runId, delay = 200, attempt = 0) {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      refreshRun(runId, attempt);
    }, delay);
  }

  function cancelRefresh() {
    clearTimeout(refreshTimer);
    refreshTimer = null;
    refreshAbort?.abort();
    refreshSeq++;
  }

  async function refreshRun(runId, attempt) {
    const mine = ++refreshSeq;
    refreshAbort?.abort();
    const controller = new AbortController();
    refreshAbort = controller;
    try {
      const response = await fetch(`/ui/runs/${runId}`, { signal: controller.signal });
      if (mine !== refreshSeq) return;
      if (response.status === 401) {
        updateLiveIndicator('stopped');
        return;
      }
      if (!response.ok) throw new Error(response.statusText);
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (mine !== refreshSeq) return;
      applyRunPage(page, runId);
    } catch {
      // Superseded, or a newer refresh is already queued: leave it to that one.
      if (mine !== refreshSeq || refreshTimer !== null) return;
      if (attempt < REFRESH_RETRY_MS.length) {
        scheduleRefresh(runId, REFRESH_RETRY_MS[attempt], attempt + 1);
      } else if (!runSource) {
        updateLiveIndicator('stopped');
      }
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
    // On the index the pipeline can be empty or show another run; a refresh
    // for the chosen run still loads into it (#330 §9).
    const loadPipeline = inPipeline || isStandalone || (!target && Boolean(workflow));
    if (!target && !loadPipeline) return;

    // Preserve in-progress approval comment, active tab, and scroll across
    // the swap; the refetched page knows nothing of them. A comment belongs
    // to the plan it was typed under, so a new approval starts empty.
    const savedWheels = captureWheels(workflow);
    if (target) for (const [stage, state] of captureWheels(target)) savedWheels.set(stage, state);
    const approvalId = root => root?.querySelector('#approval input[name="approval_id"]')?.value;
    const sameApproval = approvalId(target) === approvalId(newDetails);
    const comment = target?.querySelector('#approval input[name="comment"]')?.value ?? '';
    const activeTab = target?.dataset.section || target?.querySelector('.detail-tab.active')?.hash;
    const body = target?.querySelector('.detail-body');
    const scrollTop = body?.scrollTop ?? 0;
    const winY = window.scrollY;

    const swapState = captureSwapState([workflow, target]);
    // Nothing changed: swapping would only drop focus and section state.
    if (target && target.innerHTML === newDetails.innerHTML &&
      (!inPipeline || workflow.querySelector('[data-line]')?.outerHTML === newLine.outerHTML)) return;
    if (loadPipeline) workflow.replaceChildren(newLine);
    if (target) {
      if (inDrawer) newDetails.querySelector('#liveStatus')?.remove();
      target.replaceChildren(...newDetails.children);
      const input = target.querySelector('#approval input[name="comment"]');
      if (input && comment && sameApproval) input.value = comment;
      showSection(target, activeTab || location.hash);
      const newBody = target.querySelector('.detail-body');
      if (newBody) newBody.scrollTop = scrollTop;
      if (isStandalone) window.scrollTo(0, winY);
    }

    restoreSwapState([workflow, target], swapState);
    if (loadPipeline) {
      enhanceWheels(workflow, savedWheels);
      enhanceFsmCanvases(workflow);
    }
    if (target) {
      enhanceWheels(target, savedWheels);
      enhanceFsmCanvases(target);
    }
    const pill = newLine.querySelector('.pipeline-header .status-pill');
    if (pill && TERMINAL_PILLS.some(cls => pill.classList.contains(cls))) stopWatching();
    // The swap reset the indicator to its SSR state; reflect the stream.
    if (!onIndex) {
      updateLiveIndicator(!runSource ? 'off' : runSource.readyState === EventSource.OPEN ? 'live' : errorState(runSource));
    }
  }

  // ---------- Live step output ----------
  // `/ui/runs/{id}/output` streams what running steps write. It is followed
  // only while its tab is showing, to spare the browser's connections. Output
  // is data, never markup: it is rendered as text nodes.
  const LIVE_OUTPUT_LIMIT = 256 * 1024;
  let outputSource = null;
  const newOutput = runId => ({ runId, chunks: [], size: 0, seq: 0, top: 0, follow: true, failed: false });
  let output = newOutput(null);
  const atOutputEnd = pre => pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24;

  function outputNode(chunk) {
    return element('span', chunk.stream === 'stderr' ? 'is-stderr' : '', chunk.content);
  }

  function syncOutput() {
    const root = drawer?.open ? drawer : document.getElementById('details');
    const pre = root?.querySelector('[data-run-output]');
    const runId = drawer?.open ? drawerRunId : root?.dataset.runId;
    if (!pre || !runId || pre.closest('#output').hidden) {
      outputSource?.close();
      outputSource = null;
      return;
    }
    if (output.runId !== runId) {
      outputSource?.close();
      outputSource = null;
      output = newOutput(runId);
    }
    const target = output;
    // A swapped-in page starts with an empty panel. It is returned to where
    // the reader was, or to the end if that is where they were.
    if (pre.childElementCount !== target.chunks.length) {
      pre.replaceChildren(...target.chunks.map(outputNode));
      pre.scrollTop = target.follow ? pre.scrollHeight : target.top;
    }
    pre.onscroll = () => {
      target.top = pre.scrollTop;
      target.follow = atOutputEnd(pre);
    };
    showOutputFailure(target.failed);
    if (outputSource && outputSource.readyState !== EventSource.CLOSED) return;
    if (target.done) return;
    const source = new EventSource(`/ui/runs/${runId}/output?after_seq=${target.seq}`);
    outputSource = source;
    source.onopen = () => {
      target.failed = false;
      showOutputFailure(false);
    };
    // CLOSED means the browser gave up, as on a refused stream; after other
    // errors it reconnects by itself.
    source.onerror = () => {
      if (target !== output || source.readyState !== EventSource.CLOSED) return;
      target.failed = true;
      showOutputFailure(true);
    };
    source.addEventListener('output', event => appendOutput(target, JSON.parse(event.data)));
    source.addEventListener('done', () => {
      target.done = true;
      source.close();
    });
  }

  function showOutputFailure(failed) {
    const root = drawer?.open ? drawer : document;
    const notice = root.querySelector('[data-output-error]');
    if (notice) notice.hidden = !failed;
    root.querySelector('[data-run-output]')?.classList.toggle('is-unavailable', failed);
  }

  document.addEventListener('click', event => {
    if (event.target.closest?.('[data-output-retry]')) syncOutput();
  });

  function appendOutput(target, chunk) {
    if (target !== output || chunk.seq <= target.seq) return;
    target.seq = chunk.seq;
    target.chunks.push(chunk);
    target.size += chunk.content.length;
    const pre = (drawer?.open ? drawer : document).querySelector('[data-run-output]');
    const atEnd = pre && atOutputEnd(pre);
    pre?.append(outputNode(chunk));
    while (target.size > LIVE_OUTPUT_LIMIT && target.chunks.length > 1) {
      target.size -= target.chunks.shift().content.length;
      pre?.firstElementChild?.remove();
    }
    if (atEnd) pre.scrollTop = pre.scrollHeight;
  }

  // ---------- Trace waterfall ----------
  // The page renders the run's structure; `/ui/runs/{id}/spans` streams its
  // model, tool, MCP and git spans, followed only while the tab is showing.
  // Span names come from providers, servers and agents: text nodes only.
  let traceSource = null;
  const newTrace = runId => ({
    runId, spans: [], seq: 0, done: false, failed: false,
    totalsSeq: 0, serverTotals: null,
    live: { llmCalls: 0, input: 0, output: 0, cache: 0, cost: 0 },
  });
  let trace = newTrace(null);

  function traceRoot() {
    return drawer?.open ? drawer : document;
  }

  // Totals are the last server totals plus model calls streamed since them:
  // the server totals lag a running step (spend is recorded when it ends),
  // while the spans themselves are already stored.
  function displayTraceTotals(target) {
    const root = traceRoot();
    const totalsEl = root.querySelector('[data-trace-totals]');
    if (!totalsEl) return;
    if (!target.serverTotals) {
      const num = sel => Number(root.querySelector(sel)?.textContent) || 0;
      target.serverTotals = {
        cost: Math.round(num('[data-trace-cost]') * 1e6),
        unattributed: Math.round(num('[data-trace-unattributed]') * 1e6),
        llmCalls: num('[data-trace-llm-calls]'),
        input: num('[data-trace-input-tokens]'),
        output: num('[data-trace-output-tokens]'),
        cache: num('[data-trace-cache-tokens]'),
      };
    }
    const { unattributed } = target.serverTotals;
    const cost = target.serverTotals.cost + target.live.cost;
    const llmCalls = target.serverTotals.llmCalls + target.live.llmCalls;
    const input = target.serverTotals.input + target.live.input;
    const output = target.serverTotals.output + target.live.output;
    const cache = target.serverTotals.cache + target.live.cache;
    const set = (sel, value) => {
      const el = root.querySelector(sel);
      if (el) el.textContent = value;
    };
    set('[data-trace-cost]', (cost / 1e6).toFixed(4));
    set('[data-trace-unattributed]', (unattributed / 1e6).toFixed(4));
    set('[data-trace-llm-calls]', String(llmCalls));
    set('[data-trace-input-tokens]', String(input));
    set('[data-trace-output-tokens]', String(output));
    set('[data-trace-cache-tokens]', String(cache));
  }

  function applyTraceTotals(target, event) {
    if (target !== trace) return;
    target.serverTotals = {
      cost: event.totals.cost_micros,
      unattributed: event.totals.unattributed_micros,
      llmCalls: event.totals.llm_calls,
      input: event.totals.tokens.input,
      output: event.totals.tokens.output,
      cache: event.totals.tokens.cache_read,
    };
    target.totalsSeq = event.seq;
    target.live = { llmCalls: 0, input: 0, output: 0, cache: 0, cost: 0 };
    displayTraceTotals(target);
  }

  function spanLabel(span) {
    const detail = span.detail;
    if (detail.kind === 'llm') return `llm ${detail.provider}/${detail.model ?? detail.response_model ?? '?'}`;
    if (detail.kind === 'tool') return `tool ${detail.name}`;
    if (detail.kind === 'mcp') return ['mcp', detail.server, detail.method, detail.tool].filter(Boolean).join(' ');
    return `git ${detail.operation}`;
  }

  function spanRow(list, span) {
    const parent = list.querySelector(`[data-span-id="${CSS.escape(span.parent_span_id)}"]`);
    const depth = parent ? Number(parent.dataset.depth) + 1 : 0;
    const start = Date.parse(span.started_at);
    const row = element('li', 'trace-row is-leaf');
    row.dataset.spanId = span.span_id;
    row.dataset.depth = String(depth);
    row.dataset.start = String(start);
    row.dataset.end = String(start + span.duration_ms);
    const track = element('span', 'trace-track');
    track.append(element('span', `trace-bar is-${span.status}`));
    const cost = span.detail.kind === 'llm' ? ` $${(span.detail.cost_micros / 1e6).toFixed(4)}` : '';
    const error = span.error ? ` · ${span.error}` : '';
    row.append(
      element('span', 'trace-label', spanLabel(span)),
      track,
      element('span', 'trace-meta', `${span.status} ${span.duration_ms} ms${cost}${error}`));
    // After the parent's last descendant, so spans stay in arrival order.
    let next = parent?.nextElementSibling ?? null;
    while (next && Number(next.dataset.depth) >= depth) next = next.nextElementSibling;
    list.insertBefore(row, next);
  }

  // Bars are placed on the run's own time axis; an open span runs to its end.
  // Layout is scheduled once per animation frame, not once per span, so
  // opening a large trace is not quadratic.
  let traceLayoutFrame = null;
  function scheduleLayoutTrace() {
    if (traceLayoutFrame !== null) return;
    traceLayoutFrame = requestAnimationFrame(() => {
      traceLayoutFrame = null;
      const list = traceRoot().querySelector('[data-trace]');
      if (list) layoutTrace(list);
    });
  }

  function layoutTrace(list) {
    const rows = [...list.children];
    const first = Math.min(...rows.map(row => Number(row.dataset.start)));
    const last = Math.max(...rows.map(row => Number(row.dataset.end || row.dataset.start)));
    const total = Math.max(1, last - first);
    for (const row of rows) {
      const start = Number(row.dataset.start);
      const end = row.dataset.end ? Number(row.dataset.end) : last;
      const bar = row.querySelector('.trace-bar');
      bar.style.left = `${Math.min(99.5, (start - first) / total * 100)}%`;
      bar.style.width = `${Math.max(0.5, (end - start) / total * 100)}%`;
    }
  }

  function syncTrace() {
    const root = drawer?.open ? drawer : document.getElementById('details');
    const list = root?.querySelector('[data-trace]');
    const runId = drawer?.open ? drawerRunId : root?.dataset.runId;
    if (!list || !runId || list.closest('#trace').hidden) {
      traceSource?.close();
      traceSource = null;
      return;
    }
    if (trace.runId !== runId) {
      traceSource?.close();
      traceSource = null;
      trace = newTrace(runId);
    }
    const target = trace;
    // A swapped-in page has the structure only: put the spans back.
    if (list.querySelectorAll('.is-leaf').length !== target.spans.length) {
      for (const row of list.querySelectorAll('.is-leaf')) row.remove();
      for (const span of target.spans) spanRow(list, span);
    }
    scheduleLayoutTrace();
    displayTraceTotals(target);
    showTraceFailure(target.failed);
    if (traceSource && traceSource.readyState !== EventSource.CLOSED) return;
    if (target.done) return;
    const source = new EventSource(`/ui/runs/${runId}/spans?after_seq=${target.seq}`);
    traceSource = source;
    source.onopen = () => {
      target.failed = false;
      showTraceFailure(false);
    };
    source.onerror = () => {
      if (target !== trace || source.readyState !== EventSource.CLOSED) return;
      target.failed = true;
      showTraceFailure(true);
    };
    source.addEventListener('span', event => appendSpan(target, JSON.parse(event.data)));
    source.addEventListener('totals', event => applyTraceTotals(target, JSON.parse(event.data)));
    source.addEventListener('done', () => {
      target.done = true;
      source.close();
    });
  }

  function showTraceFailure(failed) {
    const root = drawer?.open ? drawer : document;
    const notice = root.querySelector('[data-trace-error]');
    if (notice) notice.hidden = !failed;
  }

  document.addEventListener('click', event => {
    if (event.target.closest?.('[data-trace-retry]')) syncTrace();
  });

  function appendSpan(target, span) {
    if (target !== trace || span.seq <= target.seq) return;
    target.seq = span.seq;
    target.spans.push(span);
    if (span.seq > target.totalsSeq && span.detail.kind === 'llm') {
      target.live.llmCalls += 1;
      target.live.input += span.detail.tokens.input;
      target.live.output += span.detail.tokens.output;
      target.live.cache += span.detail.tokens.cache_read;
      target.live.cost += span.detail.cost_micros;
    }
    const list = (drawer?.open ? drawer : document).querySelector('[data-trace]');
    if (!list) return;
    spanRow(list, span);
    scheduleLayoutTrace();
    displayTraceTotals(target);
  }

  // ---------- Workflows index live updates ----------
  // `/ui/workflows/events` pushes saved-workflow snapshots; rebuild the
  // table/KPIs from text nodes only (snapshot strings are data, never
  // markup), exactly like the runs list below. This page has no drawer,
  // so subscribe here, before the standalone-page early return.
  function renderWorkflows(snapshot) {
    const tbody = document.getElementById('savedWorkflowsBody');
    if (!tbody) return;
    const setText = (id, value) => {
      const el = document.getElementById(id);
      if (el) el.textContent = value;
    };
    setText('kpiSaved', String(snapshot.total));
    setText('kpiSnapshots', String(snapshot.snapshots_total));

    // Reconcile by workflow id, as renderRuns does, so a focused link
    // inside a surviving row is not destroyed by the rebuild (#483).
    const stale = new Map(Array.from(tbody.querySelectorAll('tr[data-workflow-id]'), tr => [tr.dataset.workflowId, tr]));
    const rows = snapshot.saved.map(w => {
      const tr = stale.get(w.id) ?? document.createElement('tr');
      stale.delete(w.id);
      tr.dataset.workflowId = w.id;
      if (!tr.cells.length) {
        for (let i = 0; i < 5; i++) tr.append(document.createElement('td'));
      }
      const [nameCell, revCell, descCell, byCell, updatedCell] = tr.cells;
      nameCell.className = 'workflow-cell';
      let link = nameCell.querySelector('a');
      if (!link) { link = document.createElement('a'); nameCell.append(link); }
      link.href = `/ui/workflows/${w.id}`;
      link.textContent = w.name;
      revCell.className = 'font-mono';
      revCell.textContent = `r${w.latest_revision}`;
      descCell.textContent = w.description || '—';
      byCell.textContent = w.created_by;
      updatedCell.className = 'created-cell';
      updatedCell.textContent = w.updated;
      return tr;
    });
    if (!rows.length) {
      let tr = tbody.querySelector('tr[data-empty]');
      if (!tr) {
        tr = document.createElement('tr');
        tr.dataset.empty = '1';
        const emptyCell = document.createElement('td');
        emptyCell.colSpan = 5;
        emptyCell.className = 'empty-state';
        emptyCell.append(document.createTextNode('No saved workflows yet. '));
        const link = document.createElement('a');
        link.href = '/ui/workflows/new';
        link.textContent = 'Create one';
        emptyCell.append(link, document.createTextNode('.'));
        tr.append(emptyCell);
      }
      rows.push(tr);
    }
    for (const tr of stale.values()) tr.remove();
    let next = tbody.firstElementChild;
    for (const tr of rows) {
      if (tr === next) next = next.nextElementSibling;
      else tbody.insertBefore(tr, next);
    }
  }

  function openWorkflowsStream() {
    if (!document.getElementById('savedWorkflowsBody')) return;
    workflowsSource?.close();
    const source = new EventSource('/ui/workflows/events');
    workflowsSource = source;
    source.onopen = () => updateLiveIndicator('live');
    source.onerror = () => updateLiveIndicator(errorState(source));
    source.addEventListener('workflows', event => {
      try {
        renderWorkflows(JSON.parse(event.data));
      } catch {
        // Malformed snapshot: keep the SSR table; the next push resyncs.
      }
    });
  }
  openWorkflowsStream();

  // ---------- Server-rendered live regions (backlog pages) ----------
  // The stream only says that something changed; the page refetches itself
  // and swaps the region, so markup and CSRF forms come from the server.
  // A page may mark several regions; the first one names the stream.
  function openLiveStream() {
    if (!liveRegions.length) return;
    liveSource?.close();
    const source = new EventSource(liveRegions[0].dataset.live);
    liveSource = source;
    let reading = false;
    let stale = false;

    const swap = page => {
      const fresh = page.querySelectorAll('[data-live]');
      if (fresh.length !== liveRegions.length) return;
      if (liveRegions.every((region, index) => region.innerHTML === fresh[index].innerHTML)) return;
      const swapState = captureSwapState([...liveRegions]);
      const state = document.getElementById('liveStatus')?.dataset.state;
      liveRegions.forEach((region, index) => {
        // A choice the user has not submitted yet survives the swap.
        const picked = Array.from(region.querySelectorAll('select[name]'))
          .filter(select => !select.selectedOptions[0]?.defaultSelected)
          .map(select => [select.name, select.value]);
        region.replaceChildren(...fresh[index].childNodes);
        for (const [name, value] of picked) {
          const select = region.querySelector(`select[name="${name}"]`);
          if (select) select.value = value;
        }
      });
      restoreSwapState([...liveRegions], swapState);
      // Fresh diagram nodes need their drag/zoom handlers and saved positions.
      liveRegions.forEach(region => enhanceFsmCanvases(region));
      // The swap reset the indicator to its server-rendered state.
      if (state) updateLiveIndicator(state);
    };

    // Reads run one at a time, so an older page never replaces a newer one.
    const refresh = async (attempt = 0) => {
      stale = true;
      if (reading) return;
      reading = true;
      try {
        while (stale) {
          stale = false;
          const response = await fetch(liveRegions[0].dataset.livePage ?? location.pathname + location.search);
          if (response.status === 401) {
            source.close();
            updateLiveIndicator('stopped');
            return;
          }
          if (!response.ok) throw new Error(response.statusText);
          swap(new DOMParser().parseFromString(await response.text(), 'text/html'));
          attempt = 0;
        }
      } catch {
        // No further `change` may follow, so retry what this one announced.
        if (attempt < REFRESH_RETRY_MS.length) {
          setTimeout(() => refresh(attempt + 1), REFRESH_RETRY_MS[attempt]);
        }
      } finally {
        reading = false;
      }
    };

    source.onopen = () => updateLiveIndicator('live');
    source.onerror = () => updateLiveIndicator(errorState(source));
    source.addEventListener('change', () => refresh());
  }
  openLiveStream();

  if (!drawer) {
    enhanceFsmCanvases(document);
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
    // A tab opened in the background starts with its streams closed (#395).
    if (document.hidden) suspendStreams();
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

  // Render one pushed snapshot: reconcile rows by run ID, writing snapshot
  // strings as text only (they are data, never markup), restore selection,
  // re-apply the active search/filter, and refresh the watched run's pipeline
  // when its row actually changed. Rows that stay are updated in place and
  // never moved past each other, so keyboard focus (and the inspector's
  // return-focus target) survives the update.
  const INSPECT_ARROW = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/></svg>';

  function createRunRow(run) {
    const tr = document.createElement('tr');
    tr.dataset.runId = run.id;

    const idCell = document.createElement('td');
    const inspect = element('a', 'run-id-link');
    inspect.href = `/ui/runs/${run.id}`;
    inspect.title = run.id;
    inspect.setAttribute('data-inspect', '');
    inspect.append(`${run.display_id} `);
    inspect.insertAdjacentHTML('beforeend', INSPECT_ARROW);
    idCell.append(inspect);

    const nameCell = element('td', 'workflow-cell');
    const workflowLink = document.createElement('a');
    workflowLink.title = 'Open workflow';
    workflowLink.setAttribute('data-workflow-link', '');
    nameCell.append(workflowLink);

    const statusCell = document.createElement('td');
    const pill = element('span', 'status-pill');
    pill.append(element('span', 'status-dot'), '');
    statusCell.append(pill);

    tr.append(idCell, nameCell, statusCell, element('td', 'cost-cell'), element('td', 'created-cell'));
    return tr;
  }

  function updateRunRow(tr, run) {
    tr.dataset.status = run.status_class;
    const [, nameCell, statusCell, costCell, createdCell] = tr.cells;
    const workflowLink = nameCell.querySelector('a');
    workflowLink.setAttribute('href', run.workflow_href);
    workflowLink.textContent = run.workflow_name;
    const pill = statusCell.querySelector('.status-pill');
    pill.className = `status-pill status-${run.status_class}`;
    pill.replaceChildren(pill.querySelector('.status-dot'), run.status_label);
    costCell.textContent = `$${run.cost_usd}`;
    createdCell.textContent = run.created;
  }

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

    const stale = new Map(Array.from(tbody.querySelectorAll('tr[data-run-id]'), tr => [tr.dataset.runId, tr]));
    const rows = snapshot.runs.map(run => {
      const tr = stale.get(run.id) ?? createRunRow(run);
      stale.delete(run.id);
      updateRunRow(tr, run);
      tr.classList.toggle('is-selected', run.id === chosenId);
      return tr;
    });
    // Drop departed rows first so the survivors are already in position; the
    // server-rendered `#emptyRow` stays last.
    for (const tr of stale.values()) tr.remove();
    let next = tbody.firstElementChild;
    for (const tr of rows) {
      if (tr === next) next = next.nextElementSibling;
      else tbody.insertBefore(tr, next);
    }
    lastSnapshotRuns = snapshot.runs;
    filterRows();
    if (watchedRunId && nextWatched &&
      (!prevWatched || prevWatched.status_class !== nextWatched.status_class ||
        prevWatched.cost_usd !== nextWatched.cost_usd)) {
      scheduleRefresh(watchedRunId);
    }
    // Announce only the chosen run's status; the pipeline container is not
    // a live region, or screen readers would be read the whole graph
    // on every update (#485).
    const announcer = document.getElementById('pipelineStatus');
    const chosen = snapshot.runs.find(run => run.id === chosenId);
    if (announcer && chosen) {
      const text = `${chosen.display_id} ${chosen.status_label}`;
      if (announcer.textContent !== text) announcer.textContent = text;
    }
    // The pipeline still shows an older run (the page opened with none, or
    // the shown run left the window): load and watch the chosen one (#330 §9).
    // While the inspector is open its run keeps its own stream; switching
    // the pipeline here would close that stream, so defer to its close (#482).
    if (!drawer?.open && chosenId && chosenId !== workflow?.querySelector('[data-line]')?.dataset.line) {
      watchRun(chosenId);
      scheduleRefresh(chosenId, 0);
    }
  }

  function openListStream() {
    if (!onIndex) return;
    listSource?.close();
    const source = new EventSource('/ui/events');
    listSource = source;
    source.onopen = () => updateLiveIndicator('live');
    source.onerror = () => updateLiveIndicator(errorState(source));
    source.addEventListener('runs', event => {
      try {
        renderRuns(JSON.parse(event.data));
      } catch {
        // Malformed snapshot: keep the SSR table; the next push resyncs.
      }
    });
  }
  openListStream();
  watchRun(workflow?.querySelector('[data-line]')?.dataset.line);
  enhanceWheels(document);
  enhanceFsmCanvases(document);

  drawer.addEventListener('close', () => {
    if (drawer.open) return;
    if (artifactDialog.open) artifactDialog.close();
    drawerRunId = null;
    drawer.replaceChildren();
    queueMicrotask(syncOutput);
    queueMicrotask(syncTrace);
    // A snapshot that arrived while the inspector was open was deferred
    // (#482): switch the pipeline to the chosen run now.
    const pipelineId = workflow?.querySelector('[data-line]')?.dataset.line;
    const chosenId = lastSnapshotRuns?.some(run => run.id === pipelineId)
      ? pipelineId : lastSnapshotRuns?.[0]?.id;
    if (chosenId && chosenId !== pipelineId) {
      watchRun(chosenId);
      scheduleRefresh(chosenId, 0);
    } else {
      watchRun(pipelineId);
    }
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
      enhanceFsmCanvases(workflow);
      if (inspect) {
        drawerRunId = line.dataset.line;
        const details = page.getElementById('details');
        details.querySelector('#liveStatus')?.remove();
        drawer.replaceChildren(...details.children);
        showSection(drawer, link.hash);
        drawer.showModal();
        enhanceWheels(drawer);
        enhanceFsmCanvases(drawer);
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
      if (link?.matches('.detail-tabs .detail-tab, [data-step-link], [data-step-back]')) {
        event.preventDefault();
        showSection(drawer, link.hash);
      } else if (link?.matches('.close-btn') || (event.target === drawer && event.clientX < drawer.getBoundingClientRect().left)) {
        event.preventDefault();
        drawer.close();
      }
      return;
    }
    // Workflow name navigates to the workflow GUID/snapshot; not a row select.
    if (link?.matches('[data-workflow-link]')) return;
    const row = event.target.closest('tr[data-run-id]');
    if (row || link?.matches('[data-inspect]')) {
      event.preventDefault();
      select(row, link);
    }
  });
  // A tab opened in the background starts with its streams closed (#395).
  if (document.hidden) suspendStreams();
})();
