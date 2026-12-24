  // Viewport (pan, zoom, fit) and keyboard control of the canvas.
  const stage = $('wfeStage'), edgesSvg = $('wfeEdges'), nodesDiv = $('wfeNodes'), canvas = $('wfeCanvas');
  const toWorld = (cx, cy) => { const r = canvas.getBoundingClientRect(), vp = S.layout.viewport; return { x: (cx - r.left - vp.x) / vp.zoom, y: (cy - r.top - vp.y) / vp.zoom }; };
  const clampZoom = z => Math.max(0.1, Math.min(3, Math.round(z * 1000) / 1000));

  function applyViewport() {
    const vp = S.layout.viewport;
    stage.style.transform = `translate(${vp.x}px, ${vp.y}px) scale(${vp.zoom})`;
    zoomLabel.textContent = `${Math.round(vp.zoom * 100)}%`;
  }
  // Zooms keeping the world point under (cx, cy) where it is; defaults to the
  // middle of the canvas.
  function zoomBy(factor, cx, cy) {
    const r = canvas.getBoundingClientRect(), px = cx ?? r.left + r.width / 2, py = cy ?? r.top + r.height / 2;
    const at = toWorld(px, py), zoom = clampZoom(S.layout.viewport.zoom * factor);
    S.layout.viewport = { x: px - r.left - at.x * zoom, y: py - r.top - at.y * zoom, zoom };
    applyViewport();
  }
  function fitView() {
    const rects = Object.keys(S.def.states || {}).filter(n => S.layout.nodes[n]).map(cardRect);
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!rects.length || !w || !h) return;
    const left = Math.min(...rects.map(r => r.x)), top = Math.min(...rects.map(r => r.y));
    const width = Math.max(...rects.map(r => r.x + r.w)) - left, height = Math.max(...rects.map(r => r.y + r.h)) - top;
    // The margin leaves room for wires routed outside the cards.
    const zoom = clampZoom(Math.min(1, w / (width + 120), h / (height + 160)));
    S.layout.viewport = { x: Math.round((w - width * zoom) / 2 - left * zoom), y: Math.round((h - height * zoom) / 2 - top * zoom), zoom };
    applyViewport();
  }

  const zoomLabel = el('span', { class: 'wfe-zoom-level' });
  const zoomButton = (act, text, label, fn) => el('button', { type: 'button', 'data-zoom': act, title: label, 'aria-label': label, text, onClick: fn });
  canvas.append(el('div', { class: 'wfe-zoom' },
    zoomButton('out', '−', 'Zoom out', () => zoomBy(1 / 1.2)), zoomLabel,
    zoomButton('in', '+', 'Zoom in', () => zoomBy(1.2)), zoomButton('fit', 'Fit', 'Fit to view', fitView)));
  canvas.addEventListener('wheel', e => { if (e.target.closest('.wfe-link-menu')) return; e.preventDefault(); zoomBy(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX, e.clientY); }, { passive: false });

  function deleteSelection() {
    const edge = edgesOf(S.def).find(e => e.id === S.selEdge);
    if (edge) { deleteEdge(edge); return true; }
    // The inspector owns what deleting a state entails; reuse its button.
    const button = [...$('wfeInspector').querySelectorAll('button')].find(b => b.textContent === 'Delete');
    if (!S.selected || !button) return false;
    button.click(); canvas.focus({ preventScroll: true });
    return true;
  }
  function nudge(dx, dy, repeat) {
    const pos = S.layout.nodes[S.selected];
    if (!pos) return false;
    if (!repeat) push();
    S.layout.nodes[S.selected] = { x: pos.x + dx, y: pos.y + dy };
    S.layoutDirty = true; S.idemKey = null; saveDraft(); renderCanvas(); renderBanners();
    return true;
  }
  const ARROWS = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
  document.addEventListener('keydown', e => {
    // Form fields keep their native editing keys, including undo.
    if (e.target.closest?.('input,textarea,select')) return;
    const key = e.key.toLowerCase();
    if (e.ctrlKey || e.metaKey) {
      const button = key === 'y' || (key === 'z' && e.shiftKey) ? 'btnRedo' : key === 'z' ? 'btnUndo' : null;
      if (button) { e.preventDefault(); $(button).click(); }
      return;
    }
    const inCanvas = canvas.contains(e.target);
    if (e.altKey || S.mode === 'yaml' || !(inCanvas || e.target === document.body)) return;
    let handled = false;
    if (e.key === 'Delete' || e.key === 'Backspace') handled = deleteSelection();
    else if (e.key === 'Escape') { S.selected = S.selEdge = null; renderCanvas(); renderInspector(); handled = true; }
    else if (inCanvas && ARROWS[e.key]) {
      const step = e.shiftKey ? 1 : 10, [x, y] = ARROWS[e.key];
      handled = nudge(x * step, y * step, e.repeat);
    } else if (e.key === '+' || e.key === '=') { zoomBy(1.2); handled = true; }
    else if (e.key === '-') { zoomBy(1 / 1.2); handled = true; }
    else if (e.key === '0') { fitView(); handled = true; }
    if (handled) e.preventDefault();
  });
