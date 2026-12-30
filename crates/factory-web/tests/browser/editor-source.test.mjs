// Mode switching, the YAML pane, validation feedback, import and download.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { launchBrowser } from './browser.mjs';
import { startEditorServer } from './editor-fixture.mjs';

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

// Behaves like the real endpoint: unreadable text yields only an error, while a
// readable but invalid workflow still yields its definition and YAML.
const validate = body => {
  let def;
  try { def = body.def ?? JSON.parse(body.yaml); } catch (error) { return { valid: false, error: error.message }; }
  const targets = new Set(Object.values(def.states).flatMap(s => [s.next, s.on_approve, s.on_reject, s.default]));
  const orphans = Object.keys(def.states).filter(n => n !== def.start_at && !targets.has(n));
  return {
    valid: !orphans.length,
    error: orphans.map(n => `state \`${n}\` is unreachable`).join('; ') || undefined,
    def,
    yaml: body.def ? JSON.stringify(def) : undefined,
  };
};

const chain = (...names) => ({
  version: '1', name: 'chain', start_at: names[0],
  states: Object.fromEntries(names.map((n, i) => [n, names[i + 1] ? { type: 'pass', next: names[i + 1] } : { type: 'succeed' }])),
});

async function open(t, initial) {
  const server = await startEditorServer(initial);
  server.state.validate = validate;
  t.after(() => server.close());
  const page = await browser.newPage(server.url);
  t.after(() => page.close());
  await page.waitFor("document.querySelector('.wfe-node')");
  return { server, page };
}

const click = id => `document.getElementById('${id}').click()`;
const mode = name => `document.querySelector('[data-mode="${name}"]').click()`;
const type = text => `(() => { const a = document.getElementById('wfeYaml'); a.value = ${JSON.stringify(text)}; a.dispatchEvent(new Event('input')); })()`;
const yaml = "document.getElementById('wfeYaml').value";
const banners = "document.getElementById('wfeBanners').textContent";
const names = "[...document.querySelectorAll('.wfe-node')].map(n => n.dataset.name)";
const positions = "[...document.querySelectorAll('.wfe-node')].map(n => n.style.left + ',' + n.style.top)";
const offCanvas = `(() => { const c = document.getElementById('wfeCanvas').getBoundingClientRect();
  return [...document.querySelectorAll('.wfe-node')].filter(n => { const r = n.getBoundingClientRect();
    return r.left < c.left || r.right > c.right || r.top < c.top || r.bottom > c.bottom; }).length; })()`;
const chooseFile = (text, how = 'input') => `(() => {
  const data = new DataTransfer();
  data.items.add(new File([${JSON.stringify(text)}], 'flow.yaml'));
  if (${JSON.stringify(how)} === 'drop') {
    document.getElementById('wfeCanvas').dispatchEvent(new DragEvent('drop', { dataTransfer: data, bubbles: true, cancelable: true }));
  } else {
    const input = document.getElementById('wfeFile');
    input.files = data.files;
    input.dispatchEvent(new Event('change'));
  }
})()`;

test('#164: an invalid graph shows its errors and never blocks YAML or Save', async t => {
  const { server, page } = await open(t);
  await page.evaluate(click('btnAdd'));
  await page.waitFor(`${banners}.includes('State1')`);
  await page.evaluate(mode('yaml'));
  assert.equal(await page.evaluate("document.getElementById('wfeWorkspace').dataset.view"), 'yaml');
  await page.waitFor(`${yaml}.includes('State1')`);
  await page.evaluate(click('btnSave'));
  assert.match(await page.evaluate(banners), /State1/);
  assert.equal(server.state.requests.filter(r => r.path === '/ui/workflows').length, 0);
});

test('#164: errors clear after the fix and highlight only the named state', async t => {
  const def = { ...chain('Plan', 'Done'), states: { ...chain('Plan', 'Done').states, PlanRevise: { type: 'succeed' } } };
  const { page } = await open(t, { def });
  await page.evaluate(mode('yaml'));
  await page.evaluate(type(JSON.stringify(def) + ' '));
  await page.waitFor(`${banners}.includes('PlanRevise')`);
  await page.evaluate(mode('visual'));
  assert.deepEqual(await page.evaluate("[...document.querySelectorAll('.wfe-node.invalid')].map(n => n.dataset.name)"), ['PlanRevise']);
  await page.evaluate("document.querySelector('.wfe-node[data-name=PlanRevise]').dispatchEvent(new PointerEvent('pointerdown'))");
  await page.evaluate("[...document.querySelectorAll('#wfeInspector button')].find(b => b.textContent === 'Delete').click()");
  await page.waitFor("document.getElementById('wfStatusBadge').textContent !== 'Invalid'");
  assert.doesNotMatch(await page.evaluate(banners), /unreachable/);
});

test('#165: pasted YAML is laid out and fitted into view', async t => {
  const { page } = await open(t);
  await page.evaluate(mode('yaml'));
  await page.evaluate(type(JSON.stringify(chain('A', 'B', 'C', 'D', 'E', 'F'))));
  await page.waitFor(`${names}.length === 6`);
  await page.evaluate(mode('visual'));
  assert.equal(await page.evaluate(`new Set(${positions}).size`), 6);
  assert.equal(await page.evaluate("document.querySelectorAll('.wfe-edges path.edge').length"), 5);
  assert.equal(await page.evaluate(offCanvas), 0);
});

test('#165: states that already have a position keep it', async t => {
  const { page } = await open(t, { def: chain('A', 'B'), layout: { nodes: { A: { x: 7, y: 9 }, B: { x: 400, y: 9 } }, viewport: { x: 40, y: 40, zoom: 1 } } });
  await page.evaluate(mode('yaml'));
  await page.evaluate(type(JSON.stringify(chain('A', 'B', 'C'))));
  await page.waitFor(`${names}.length === 3`);
  const after = await page.evaluate(positions);
  assert.deepEqual(after.slice(0, 2), ['7px,9px', '400px,9px']);
  assert.ok(!after.slice(0, 2).includes(after[2]));
});

test('#167: unreadable YAML pauses visual editing instead of being overwritten', async t => {
  const { page } = await open(t);
  await page.evaluate(mode('yaml'));
  await page.evaluate(type('# my note\nBroken: {type: task}'));
  await page.waitFor("document.getElementById('wfStatusBadge').textContent === 'Invalid'");
  await page.evaluate(mode('visual'));
  await page.waitFor(`${banners}.includes('visual editing is paused')`);
  assert.equal(await page.evaluate("['wfeCanvas','wfeInspector','btnAdd','wfName','wfMaxOut','btnLayout'].every(id => document.getElementById(id).inert)"), true);
  await page.evaluate(mode('yaml'));
  assert.match(await page.evaluate(yaml), /^# my note/);
});

test('#167: typing in the YAML pane is its own undo step', async t => {
  const { page } = await open(t);
  await page.evaluate(click('btnAdd'));
  await page.evaluate(mode('yaml'));
  await page.waitFor(`${yaml}.includes('State1')`);
  const generated = await page.evaluate(yaml);
  await page.evaluate(type(`${generated} `));
  await page.evaluate(type(`${generated}   `));
  await page.evaluate(click('btnUndo'));
  assert.equal(await page.evaluate(yaml), generated);
  assert.equal(await page.evaluate(`${names}.length`), 2);
  await page.evaluate(click('btnRedo'));
  assert.equal(await page.evaluate(yaml), `${generated}   `);
});

test('#167: a restored draft with unreadable text stays protected', async t => {
  const { page } = await open(t);
  await page.evaluate(mode('yaml'));
  await page.evaluate(type('not yaml: ['));
  await page.evaluate("window.beforeReload = true; window.addEventListener('beforeunload', e => e.stopImmediatePropagation(), true); setTimeout(() => location.reload())");
  await page.waitFor(`!window.beforeReload && document.readyState === 'complete' && document.querySelector('.wfe-problems')`);
  assert.equal(await page.evaluate(yaml), 'not yaml: [');
  assert.equal(await page.evaluate("document.getElementById('wfeCanvas').inert"), true);
});

test('#168: there is no Split view', async t => {
  const { page } = await open(t);
  assert.deepEqual(await page.evaluate("[...document.querySelectorAll('[data-mode]')].map(b => b.dataset.mode)"), ['visual', 'yaml']);
});

test('#169: a chosen file replaces the graph, lays it out and can be undone', async t => {
  const { page } = await open(t);
  await page.evaluate("window.confirm = () => true");
  await page.evaluate(chooseFile(JSON.stringify(chain('A', 'B', 'Done'))));
  await page.waitFor(`${names}.join() === 'A,B,Done'`);
  assert.equal(await page.evaluate(`new Set(${positions}).size`), 3);
  await page.evaluate(click('btnUndo'));
  await page.waitFor(`${names}.join() === 'Done'`);
});

test('#169: replacing unsaved work needs confirmation, and dropping a file works', async t => {
  const { page } = await open(t);
  await page.evaluate(click('btnAdd'));
  await page.evaluate("window.asked = 0; window.confirm = () => { window.asked += 1; return false; }");
  await page.evaluate(chooseFile(JSON.stringify(chain('A', 'B')), 'drop'));
  await page.waitFor('window.asked === 1');
  assert.deepEqual(await page.evaluate(names), ['Done', 'State1']);
  await page.evaluate('window.confirm = () => true');
  await page.evaluate(chooseFile(JSON.stringify(chain('A', 'B')), 'drop'));
  await page.waitFor(`${names}.join() === 'A,B'`);
});

test('#169: an unreadable file is shown with its error', async t => {
  const { page } = await open(t);
  await page.evaluate(chooseFile('nope: ['));
  await page.waitFor("document.getElementById('wfeWorkspace').dataset.view === 'yaml'");
  assert.equal(await page.evaluate(yaml), 'nope: [');
  assert.ok(await page.evaluate("document.querySelector('.wfe-problems')?.textContent"));
});

test('#169: Download saves the current graph, even while it is invalid', async t => {
  const { page } = await open(t);
  await page.evaluate(`URL.createObjectURL = blob => { blob.text().then(text => { window.saved = text; }); return 'blob:x'; };
    HTMLAnchorElement.prototype.click = function () { window.savedAs = this.download; };`);
  await page.evaluate(click('btnAdd'));
  await page.evaluate(click('btnDownload'));
  await page.waitFor('window.savedAs && window.saved');
  assert.equal(await page.evaluate('window.savedAs'), 'demo.yaml');
  assert.match(await page.evaluate('window.saved'), /State1/);
});

test('#330 §4 typing in the YAML view cannot discard visual edits being converted', async t => {
  const { page } = await open(t);
  // Both clicks in one evaluate, so the conversion timer cannot fire between them.
  await page.evaluate(`window.seenReadOnly = (() => { ${click('btnAdd')}; ${mode('yaml')}; return document.getElementById('wfeYaml').readOnly; })()`);
  assert.equal(await page.evaluate('window.seenReadOnly'), true);
  await page.waitFor(`${yaml}.includes('State1')`);
  assert.equal(await page.evaluate("document.getElementById('wfeYaml').readOnly"), false);
  assert.match(await page.evaluate(yaml), /State1/);
});

test('#490 integers above 2^53 disable visual editing instead of being rounded', async t => {
  const def = {
    version: '1', name: 'demo', start_at: 'P',
    states: { P: { type: 'pass', result: { installation_id: 9007199254740992 }, next: 'Done' }, Done: { type: 'succeed' } },
  };
  const yamlText = '{"version":"1","name":"demo","start_at":"P","states":{"P":{"type":"pass","result":{"installation_id":9007199254740993},"next":"Done"},"Done":{"type":"succeed"}}}';
  const { page } = await open(t, { def, yaml: yamlText });
  await page.waitFor(`${banners}.includes('2^53')`);
  assert.equal(await page.evaluate("document.getElementById('wfeCanvas').inert"), true);
  assert.equal(await page.evaluate("document.getElementById('wfeInspector').inert"), true);
  assert.equal(await page.evaluate("document.getElementById('btnAdd').inert"), true);
  assert.match(await page.evaluate(yaml), /9007199254740993/);
  await page.evaluate(click('btnAdd'));
  assert.deepEqual(await page.evaluate(names), ['P', 'Done']);
});
