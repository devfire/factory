// Canvas behaviour: wire routing and visibility (#166), slots and wire
// editing (#171), navigation and keyboard (#176).
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { launchBrowser } from './browser.mjs';
import { startEditorServer } from './editor-fixture.mjs';

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

const task = extra => ({ type: 'task', action: { kind: 'command', argv: ['true'] }, ...extra });
const workflow = states => ({ version: '1', name: 'demo', start_at: Object.keys(states)[0], states });
const pair = () => workflow({ A: task({ next: 'B' }), B: { type: 'succeed' } });

// Synthetic input: the CSS and listeners under test see the same events a
// mouse and keyboard produce.
const HELPERS = `
  window.q = s => document.querySelector(s);
  window.card = n => q('.wfe-node[data-name="' + n + '"]');
  window.center = n => { const r = n.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; };
  window.fire = (target, type, at) => target.dispatchEvent(new PointerEvent(type, { bubbles: true, clientX: at.x, clientY: at.y }));
  window.drag = (from, to, start = center(from)) => { fire(from, 'pointerdown', start); fire(window, 'pointermove', to); fire(window, 'pointerup', to); };
  window.click = n => n.dispatchEvent(new MouseEvent('click', { bubbles: true }));
  window.key = (key, extra = {}) => (document.activeElement || document.body).dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...extra }));
  window.stored = () => JSON.parse(sessionStorage.getItem('factory:wf-draft:anon:new'));
  // Share of points along a wire at which the wire itself is what is on top.
  window.visible = path => {
    const length = path.getTotalLength(), m = path.getScreenCTM();
    let seen = 0;
    for (let i = 1; i < 40; i++) {
      const p = path.getPointAtLength(length * i / 40).matrixTransform(m);
      if (document.elementFromPoint(p.x, p.y)?.closest('.wfe-wire')) seen++;
    }
    return { share: seen / 39, length };
  };`;

async function open(t, initial) {
  const server = await startEditorServer(initial);
  t.after(() => server.close());
  const page = await browser.newPage(server.url);
  t.after(async () => {
    await page.evaluate('sessionStorage.clear()');
    await page.close();
  });
  await page.waitFor("document.querySelector('.wfe-node')");
  await page.evaluate(HELPERS);
  return page;
}

test('a wire stays visible wherever its target is dragged', async t => {
  // Zoomed out so every offset below stays inside the test window.
  const layout = { nodes: { A: { x: 450, y: 250 }, B: { x: 850, y: 250 } }, viewport: { x: 0, y: 0, zoom: 0.4 } };
  const page = await open(t, { def: pair(), layout });
  // Offsets of B from A: right, barely right, touching, on top, left, stacked, diagonal.
  const offsets = [[400, 0], [205, 0], [200, 0], [201, 0], [40, 0], [0, 0], [-60, 30], [-200, 0], [-400, 0],
    [0, 130], [0, -130], [0, 110], [0, 100], [220, 140], [-230, -150]];
  for (const [dx, dy] of offsets) {
    const seen = await page.evaluate(`(() => {
      const a = card('A').getBoundingClientRect(), b = card('B').getBoundingClientRect(), from = center(card('B'));
      drag(card('B'), { x: from.x + a.left + ${dx} * 0.4 - b.left, y: from.y + a.top + ${dy} * 0.4 - b.top });
      return visible(q('.wfe-wire path.edge'));
    })()`);
    assert.ok(seen.share > 0.8 && seen.length > 25, `offset ${dx},${dy}: ${JSON.stringify(seen)}`);
  }
});

test('parallel wires get separate paths and labels', async t => {
  const def = workflow({
    C: { type: 'choice', choices: [{ condition: { is_present: { variable: '$.a', value: true } }, next: 'D' }], default: 'D' },
    D: task({ next: 'C' }),
  });
  const page = await open(t, { def });
  const wires = await page.evaluate(`[...document.querySelectorAll('.wfe-wire')].map(w => {
    const r = w.querySelector('text').getBoundingClientRect();
    return { d: w.querySelector('path.edge').getAttribute('d'), top: r.top, bottom: r.bottom };
  }).sort((a, b) => a.top - b.top)`);
  assert.equal(wires.length, 3);
  assert.equal(new Set(wires.map(w => w.d)).size, 3);
  for (let i = 1; i < wires.length; i++) assert.ok(wires[i].top >= wires[i - 1].bottom - 2, JSON.stringify(wires));
});

test('added states never cover existing ones', async t => {
  const page = await open(t);
  for (const kind of ['task', 'choice', 'task', 'wait_for_approval', 'pass', 'fail', 'task', 'task', 'task', 'task', 'task', 'task']) {
    await page.evaluate(`q('#addKind').value = '${kind}'; q('#btnAdd').click()`);
  }
  const clashes = await page.evaluate(`(() => {
    const r = [...document.querySelectorAll('.wfe-node')].map(n => n.getBoundingClientRect());
    return r.flatMap((a, i) => r.slice(i + 1).filter(b => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom)).length;
  })()`);
  assert.equal(clashes, 0);
});

test('every outgoing slot has its own port and terminal states have none', async t => {
  const def = workflow({
    G: { type: 'wait_for_approval', prompt: 'p', on_approve: '', on_reject: '' },
    C: { type: 'choice', choices: [{ condition: { is_present: { variable: '$.a', value: true } }, next: '' }] },
    T: task({ end: true }),
    S: { type: 'succeed' },
    F: { type: 'fail', error_code: 'E', cause: 'c' },
  });
  const page = await open(t, { def });
  assert.equal(await page.evaluate("document.querySelectorAll('[data-name=S] .out, [data-name=F] .out').length"), 0);
  const wire = (from, slot, to) => page.evaluate(`card('${to}').scrollIntoView({ block: 'center' }); drag(q('[data-name=${from}] .out[data-slot="${slot}"]'), center(card('${to}')))`);
  await wire('G', 'reject', 'F');
  await wire('C', 'choice:0', 'S');
  await wire('C', 'default', 'F');
  await wire('C', 'choice:new', 'T');
  await wire('T', 'catch:new', 'F');
  await wire('T', 'next', 'S');
  const { states } = await page.evaluate('stored().def');
  assert.deepEqual([states.G.on_approve, states.G.on_reject], ['', 'F']);
  assert.deepEqual(states.C.choices.map(c => c.next), ['S', 'T']);
  assert.equal(states.C.default, 'F');
  assert.deepEqual(states.T.catch, [{ error_equals: ['States.ALL'], next: 'F' }]);
  assert.equal(states.T.next, 'S');
  assert.equal(states.T.end, undefined);
});

test('clicking a wire selects it and deleting is explicit', async t => {
  const page = await open(t, { def: pair() });
  const wires = () => page.evaluate("document.querySelectorAll('.wfe-wire').length");
  await page.evaluate("click(q('.wfe-wire path.edge-hit') || q('path.edge'))");
  assert.equal(await wires(), 1);
  await page.evaluate("click(q('.wfe-wire-delete'))");
  assert.equal(await wires(), 0);
  await page.evaluate("key('z', { ctrlKey: true })");
  assert.equal(await wires(), 1);
  await page.evaluate("click(q('.wfe-wire text')); key('Delete')");
  assert.equal(await wires(), 0);
});

test('states are focusable and follow keyboard shortcuts', async t => {
  const layout = { nodes: { A: { x: 40, y: 40 }, B: { x: 400, y: 40 } }, viewport: { x: 0, y: 0, zoom: 1 } };
  const page = await open(t, { def: pair(), layout });
  const left = () => page.evaluate("parseInt(card('A').style.left, 10)");
  await page.evaluate("card('A').focus(); key('ArrowRight'); key('ArrowRight', { shiftKey: true })");
  assert.equal(await left(), 51);
  assert.equal(await page.evaluate('document.activeElement.dataset.name'), 'A');
  await page.evaluate("key('z', { ctrlKey: true })");
  assert.equal(await left(), 50);
  await page.evaluate("key('y', { ctrlKey: true })");
  assert.equal(await left(), 51);
  await page.evaluate("q('#wfName').focus(); key('Delete')");
  assert.equal(await page.evaluate("document.querySelectorAll('.wfe-node').length"), 2);
  await page.evaluate("card('B').focus(); key('Delete')");
  assert.deepEqual(await page.evaluate("[...document.querySelectorAll('.wfe-node')].map(n => n.dataset.name)"), ['A']);
});

const chain = () => workflow(Object.fromEntries(Array.from({ length: 12 }, (_, i) =>
  [`S${i}`, i < 11 ? task({ next: `S${i + 1}` }) : { type: 'succeed' }])));
const allInside = `(() => {
  const c = q('#wfeCanvas').getBoundingClientRect();
  return [...document.querySelectorAll('.wfe-node')].every(n => {
    const r = n.getBoundingClientRect();
    return r.left >= c.left && r.right <= c.right && r.top >= c.top && r.bottom <= c.bottom;
  });
})()`;

test('large graphs open and auto-layout fitted, with a fit control', async t => {
  const page = await open(t, { def: chain() });
  assert.ok(await page.evaluate(allInside), 'on open');
  await page.evaluate("for (let i = 0; i < 8; i++) click(q('[data-zoom=in]'))");
  assert.ok(!(await page.evaluate(allInside)));
  await page.evaluate("click(q('[data-zoom=fit]'))");
  assert.ok(await page.evaluate(allInside), 'after fit');
  await page.evaluate("click(q('[data-zoom=in]')); click(q('#btnLayout'))");
  assert.ok(await page.evaluate(allInside), 'after auto-layout');
});

test('wheel zoom keeps the point under the pointer still', async t => {
  const page = await open(t, { def: pair() });
  const moved = await page.evaluate(`(() => {
    const before = center(card('B'));
    card('B').dispatchEvent(new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: -100, clientX: before.x, clientY: before.y }));
    const now = center(card('B'));
    return Math.hypot(now.x - before.x, now.y - before.y);
  })()`);
  assert.ok(moved < 1.5, `moved ${moved}px`);
});

test('the workspace fits in the window', async t => {
  const page = await open(t);
  await page.cdp('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  // The app stylesheet, absent here, removes the default body margin.
  await page.evaluate("document.body.style.margin = '0'");
  assert.ok(await page.evaluate("document.documentElement.scrollHeight <= innerHeight"));
  assert.ok(await page.evaluate("q('#wfeWorkspace').getBoundingClientRect().bottom <= innerHeight"));
});

test('a new workflow opens on a blank canvas that cannot be saved yet', async t => {
  const server = await startEditorServer({ def: null, yaml: '', name: '' });
  t.after(() => server.close());
  const page = await browser.newPage(server.url);
  t.after(async () => { await page.evaluate('sessionStorage.clear()'); await page.close(); });
  await page.waitFor("document.querySelector('#btnSave').disabled");
  assert.equal(await page.evaluate("document.querySelectorAll('.wfe-node').length"), 0);
  await page.evaluate("document.getElementById('btnAdd').click()");
  assert.equal(await page.evaluate("document.querySelector('#btnSave').disabled"), false);
  assert.equal(await page.evaluate("document.querySelector('.wfe-badge').closest('.wfe-node').dataset.name"), 'State1');
});

test('a wire dropped on empty canvas asks which state to link', async t => {
  const def = workflow({ A: task({ next: 'B' }), B: task({ end: true }), C: { type: 'succeed' } });
  const layout = { nodes: { A: { x: 40, y: 40 }, B: { x: 300, y: 40 }, C: { x: 560, y: 40 } }, viewport: { x: 0, y: 0, zoom: 1 } };
  const page = await open(t, { def, layout });
  const drop = (from, slot) => page.evaluate(`(() => {
    const c = q('#wfeCanvas').getBoundingClientRect();
    drag(q('[data-name=${from}] .out[data-slot="${slot}"]'), { x: c.left + 100, y: Math.min(c.bottom, innerHeight) - 40 });
  })()`);
  const offered = () => page.evaluate("[...document.querySelectorAll('.wfe-link-menu [data-target]')].map(b => b.dataset.target)");
  await drop('A', 'next');
  assert.deepEqual(await offered(), ['C']); // not itself, not its current target
  assert.ok(await page.evaluate("Boolean(q('path.edge.draft'))"));
  await page.evaluate("key('Escape')");
  assert.ok(await page.evaluate("!q('.wfe-link-menu') && !q('path.edge.draft')"));
  await drop('B', 'next');
  assert.deepEqual(await offered(), ['A', 'C']);
  await page.evaluate("click(q('.wfe-link-menu [data-target=C]'))");
  assert.equal(await page.evaluate('stored().def.states.B.next'), 'C');
  assert.equal(await page.evaluate("q('.wfe-link-menu')"), null);
});

test('every wire runs from its output port to the target input port', async t => {
  const def = workflow({
    C: { type: 'choice', choices: [{ condition: { is_present: { variable: '$.a', value: true } }, next: 'D' }], default: 'E' },
    D: task({ next: 'C', catch: [{ error_equals: ['States.ALL'], next: 'E' }] }),
    E: { type: 'succeed' },
  });
  // Forward, backward and stacked targets.
  const layout = { nodes: { C: { x: 60, y: 60 }, D: { x: 400, y: 200 }, E: { x: 60, y: 320 } }, viewport: { x: 0, y: 0, zoom: 1 } };
  const page = await open(t, { def, layout });
  const wires = await page.evaluate(`[...document.querySelectorAll('.wfe-wire path.edge')].map(p => {
    const { from, to, slot } = p.dataset, m = p.getScreenCTM();
    const touches = (at, port) => {
      const s = p.getPointAtLength(at).matrixTransform(m), r = port.getBoundingClientRect();
      return s.x >= r.left - 1.5 && s.x <= r.right + 1.5 && s.y >= r.top - 1.5 && s.y <= r.bottom + 1.5;
    };
    return { from, to, start: touches(0, card(from).querySelector('[data-slot="' + slot + '"]')),
      end: touches(p.getTotalLength(), card(to).querySelector('.wfe-port.in')) };
  })`);
  assert.equal(wires.length, 4);
  for (const w of wires) assert.ok(w.start && w.end, JSON.stringify(w));
});

test('#487 a drag keeps following the pointer when the canvas re-renders mid-drag', async t => {
  const page = await open(t);
  await page.evaluate(`q('#btnAdd').click()`);
  // Hold the new card and let the 250ms syncAstToYaml re-render replace it.
  const start = await page.evaluate(`center(card('State1'))`);
  const beforeLeft = await page.evaluate(`card('State1').style.left`);
  await page.evaluate(`fire(card('State1'), 'pointerdown', center(card('State1')))`);
  await page.evaluate(`new Promise(r => setTimeout(r, 400))`);
  const to = { x: start.x + 120, y: start.y + 40 };
  await page.evaluate(`fire(window, 'pointermove', ${JSON.stringify(to)})`);
  await page.evaluate(`fire(window, 'pointerup', ${JSON.stringify(to)})`);
  const left = await page.evaluate(`card('State1').style.left`);
  const storedLeft = await page.evaluate(`stored().layout.nodes.State1.x + 'px'`);
  assert.equal(left, storedLeft);
  assert.notEqual(left, beforeLeft);
});
