// State inspector: every DSL field is editable (#170), rejected input is kept
// and explained (#172), and editing does not steal focus or clicks (#173).
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { after, before, test } from 'node:test';
import { launchBrowser } from './browser.mjs';
import { startEditorServer } from './editor-fixture.mjs';

// examples/plan-review-loop.yaml as JSON.
const EXAMPLE = JSON.parse(await readFile(new URL('plan-review-loop.def.json', import.meta.url), 'utf8'));

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

const q = JSON.stringify;
const field = f => `document.querySelector(${q(`#wfeInspector [data-f="${f}"]`)})`;

async function open(t, def) {
  const server = await startEditorServer(def ? { def } : {});
  t.after(() => server.close());
  const page = await browser.newPage(server.url);
  t.after(() => page.close());
  await page.waitFor("document.getElementById('wfeInspector').childElementCount");
  const ui = {
    server, page,
    select: name => page.evaluate(`document.querySelector(${q(`.wfe-node[data-name="${name}"]`)}).dispatchEvent(new PointerEvent('pointerdown', { bubbles: true })); dispatchEvent(new PointerEvent('pointerup'))`),
    set: (f, value) => page.evaluate(`{ const n = ${field(f)}; if (!n) throw new Error('no field ' + ${q(f)});
      if (n.type === 'checkbox') n.checked = ${q(value)}; else n.value = ${q(value)};
      if (n.nodeName === 'SELECT' && n.value !== ${q(value)}) throw new Error('no option ' + ${q(value)});
      n.dispatchEvent(new Event('change', { bubbles: true })); }`),
    value: f => page.evaluate(`${field(f)}.value`),
    error: f => page.evaluate(`${field(f)}.closest('label').querySelector('.wfe-error')?.textContent ?? ''`),
    click: f => page.evaluate(`${field(f)}.click()`),
    // Saves and returns the definition the editor sent to the server.
    async saved() {
      await page.evaluate("document.getElementById('btnSave').click()");
      await page.waitFor("document.getElementById('elsewhere') !== null");
      return server.state.requests.find(r => r.path === '/ui/workflows/validate').body.def;
    },
  };
  return ui;
}

const oneTask = (action, extra = {}) => ({
  version: '1', name: 'demo', start_at: 'Work', default_max_output_bytes: 1024,
  states: { Work: { type: 'task', action, next: 'Done', ...extra }, Done: { type: 'succeed' } },
});

async function buildCondition(ui, path, cond) {
  const [[op, body]] = Object.entries(cond);
  await ui.set(`${path}.op`, op);
  if (op === 'and' || op === 'or') {
    for (const [i, child] of body.entries()) {
      if (i) await ui.click(`${path}.add`);
      await buildCondition(ui, `${path}.${i}`, child);
    }
  } else if (op === 'not') await buildCondition(ui, `${path}.not`, body);
  else {
    await ui.set(`${path}.variable`, body.variable);
    await ui.set(`${path}.value`, String(body.value));
  }
}

async function buildTask(ui, state) {
  const { kind, ...action } = state.action;
  await ui.set('action.kind', kind);
  if (action.skills) await ui.set('action.limit_skills', true);
  for (const [name, value] of Object.entries(action)) {
    if (kind === 'omp_yolo' && name === 'network') continue; // no control for omp_yolo (#489); enabled is its default
    if (name === 'argv' || name === 'env') await ui.set(`action.${name}`, JSON.stringify(value));
    else if (Array.isArray(value)) await ui.set(`action.${name}`, value.join('\n'));
    else await ui.set(`action.${name}`, value);
  }
  await ui.set('idempotency', state.idempotency);
  if (state.next) await ui.set('next', state.next);
  else await ui.set('end', state.end);
  if (state.retry) await ui.set('retry', JSON.stringify(state.retry));
  if (state.catch) await ui.set('catch', JSON.stringify(state.catch));
}

test('#170: examples/plan-review-loop.yaml can be built in the inspector', async t => {
  const ui = await open(t, { version: '1', name: '', start_at: '', states: {} });
  const { page } = ui;
  await page.evaluate(`for (const [id, v] of [['wfName', ${q(EXAMPLE.name)}], ['wfMaxOut', '${EXAMPLE.default_max_output_bytes}']]) {
    const n = document.getElementById(id); n.value = v; n.dispatchEvent(new Event('change')); }`);
  // The start state is added first; targets must exist before they are chosen.
  for (const [name, state] of Object.entries(EXAMPLE.states).sort(([a]) => (a === EXAMPLE.start_at ? -1 : 0))) {
    await page.evaluate(`document.getElementById('addKind').value = ${q(state.type)}; document.getElementById('btnAdd').click()`);
    await ui.set('name', name);
  }
  for (const [name, state] of Object.entries(EXAMPLE.states)) {
    await ui.select(name);
    if (state.type === 'task') await buildTask(ui, state);
    else if (state.type === 'choice') {
      for (const [i, rule] of state.choices.entries()) {
        await ui.click('choices.add');
        await buildCondition(ui, `choices.${i}`, rule.condition);
        await ui.set(`choices.${i}.next`, rule.next);
      }
      await ui.set('default', state.default);
    } else {
      for (const [f, value] of Object.entries(state)) if (f !== 'type') await ui.set(f, String(value));
    }
    assert.ok(await page.evaluate("[...document.getElementById('wfeInspector').childNodes].every(n => n.nodeType === 1)"), `stray text in ${name}`);
    assert.deepEqual(await page.evaluate("[...document.querySelectorAll('#wfeInspector .wfe-error, #wfeInspector .wfe-warn')].map(n => n.textContent)"), [], name);
  }
  // omp_yolo actions no longer carry an explicit network field (#489).
  const expected = structuredClone(EXAMPLE);
  for (const s of Object.values(expected.states)) if (s.action?.kind === 'omp_yolo') delete s.action.network;
  assert.deepEqual(await ui.saved(), expected);
});

test('#170: skills, LLM pin and nested conditions are editable', async t => {
  const def = oneTask({ kind: 'omp_yolo', prompt: 'p', model: 'openai/gpt' }, { next: 'Pick' });
  def.states.Pick = { type: 'choice', choices: [{ condition: { is_present: { variable: '$.a', value: true } }, next: 'Done' }] };
  const ui = await open(t, def);
  await ui.select('Work');
  await ui.set('action.llm_provider_ref', 'openai-0123456789ab');
  await ui.set('action.limit_skills', true);
  await ui.select('Pick');
  await ui.set('choices.0.op', 'not');
  await ui.set('choices.0.not.op', 'or');
  await ui.click('choices.0.not.add');
  const { states } = await ui.saved();
  assert.equal(states.Work.action.llm_provider_ref, 'openai-0123456789ab');
  assert.deepEqual(states.Work.action.skills, []);
  assert.deepEqual(states.Pick.choices[0].condition, { not: { or: [
    { is_present: { variable: '$.a', value: true } }, { boolean_equals: { variable: '$.ok', value: true } },
  ] } });
});

test('#170: switching the action kind keeps the fields', async t => {
  const action = { kind: 'command', argv: ['make'], env: { A: 'b' }, workspace: 'writable_worktree', network: 'enabled', inputs: ['in.md'], outputs: ['out.md'], publish_revision: true };
  const ui = await open(t, oneTask(action));
  await ui.select('Work');
  await ui.set('action.kind', 'omp_yolo');
  assert.equal(await ui.value('action.model'), '', 'no model is picked on the user’s behalf');
  assert.equal(await ui.value('action.inputs'), 'in.md');
  assert.equal(await ui.value('action.workspace'), 'writable_worktree');
  await ui.set('action.model', 'openai/gpt');
  await ui.set('action.kind', 'git_publish');
  await ui.set('action.kind', 'command');
  assert.deepEqual((await ui.saved()).states.Work.action, action);
});

test('#170: switching to git_publish drops workspace, which the DSL rejects', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: ['make'], workspace: 'writable_worktree', network: 'enabled' }));
  await ui.select('Work');
  await ui.set('action.kind', 'git_publish');
  assert.deepEqual((await ui.saved()).states.Work.action, { kind: 'git_publish', network: 'enabled' });
});

test('#172: a duplicate state name is kept in the field and explained', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: [] }));
  await ui.select('Work');
  await ui.set('name', 'Done');
  assert.equal(await ui.value('name'), 'Done');
  assert.match(await ui.error('name'), /already exists/);
  await ui.set('name', 'Build');
  assert.equal(await ui.error('name'), '');
  assert.deepEqual(Object.keys((await ui.saved()).states).sort(), ['Build', 'Done']);
});

test('#172: unusable JSON and numbers are kept, explained and block saving', async t => {
  const retry = [{ error_equals: ['X'] }];
  const ui = await open(t, oneTask({ kind: 'command', argv: ['make'] }, { retry }));
  await ui.select('Work');
  const bad = { retry: '{"error_equals":["Y"]}', catch: '{}', 'action.argv': '["make"', 'action.max_output_bytes': '1.5' };
  for (const [f, text] of Object.entries(bad)) {
    await ui.set(f, text);
    assert.equal(await ui.value(f), text, f);
    assert.notEqual(await ui.error(f), '', f);
  }
  // Leaving the state and coming back does not lose what was typed.
  await ui.select('Done');
  await ui.select('Work');
  assert.equal(await ui.value('retry'), bad.retry);
  await ui.page.evaluate("document.getElementById('btnSave').click()");
  await ui.page.waitFor("document.querySelector('.wfe-banner.err')?.textContent.includes('before saving')");
  assert.equal(ui.server.state.requests.length, 0);
  await ui.set('retry', JSON.stringify(retry));
  await ui.set('catch', '[]');
  await ui.set('action.argv', '["make"]');
  await ui.set('action.max_output_bytes', '');
  assert.deepEqual((await ui.saved()).states.Work.retry, retry);
});

test('#172: an invalid workflow output limit is kept and explained', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: [] }));
  const max = "document.getElementById('wfMaxOut')";
  await ui.page.evaluate(`${max}.value = '0'; ${max}.dispatchEvent(new Event('change'))`);
  assert.equal(await ui.page.evaluate(`${max}.value`), '0');
  assert.match(await ui.page.evaluate("document.querySelector('.wfe-meta .wfe-error:not([hidden])')?.textContent"), /whole number/);
});

test('#172: deleting a state clears the references to it and says so', async t => {
  const def = oneTask({ kind: 'command', argv: [] }, { catch: [{ error_equals: ['X'], next: 'Done' }] });
  def.states.Ask = { type: 'wait_for_approval', prompt: 'ok?', on_approve: 'Done', on_reject: 'Work' };
  const ui = await open(t, def);
  await ui.select('Done');
  await ui.click('delete');
  const notice = await ui.page.evaluate("document.querySelector('#wfeInspector [role=status]').textContent");
  for (const ref of ['Work (next)', 'Work (catch #1)', 'Ask (on approve)']) assert.ok(notice.includes(ref), notice);
  await ui.select('Ask');
  assert.match(await ui.page.evaluate(`${field('on_approve')}.closest('label').textContent`), /Choose a target/);
  const { states } = await ui.saved();
  assert.equal(states.Work.next, undefined);
  assert.equal(states.Work.catch[0].next, '');
  assert.equal(states.Ask.on_approve, '');
});

test('#172: changing a choice operator converts the value type', async t => {
  const def = oneTask({ kind: 'command', argv: [] }, { next: 'Pick' });
  def.states.Pick = { type: 'choice', choices: [{ condition: { boolean_equals: { variable: '$.a', value: true } }, next: 'Done' }] };
  const ui = await open(t, def);
  await ui.select('Pick');
  await ui.set('choices.0.op', 'string_equals');
  assert.equal(await ui.value('choices.0.value'), 'true');
  await ui.set('choices.0.value', 'approved');
  await ui.set('choices.0.op', 'numeric_equals');
  assert.equal(await ui.value('choices.0.value'), 'approved');
  assert.match(await ui.error('choices.0.value'), /not a valid value/);
  await ui.set('choices.0.value', '7');
  assert.deepEqual((await ui.saved()).states.Pick.choices[0].condition, { numeric_equals: { variable: '$.a', value: 7 } });
});

const press = async (page, key, code, windowsVirtualKeyCode) => {
  for (const type of ['rawKeyDown', 'keyUp']) await page.cdp('Input.dispatchKeyEvent', { type, key, code, windowsVirtualKeyCode });
};
const type = async (page, f, text) => {
  await page.evaluate(`${field(f)}.focus(); ${field(f)}.select()`);
  await page.cdp('Input.insertText', { text });
};

test('#173: Tab moves to the next field and typing continues there', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: [] }));
  const { page } = ui;
  await ui.select('Work');
  await type(page, 'action.max_output_bytes', '2048');
  await press(page, 'Tab', 'Tab', 9);
  assert.equal(await page.evaluate('document.activeElement.dataset.f'), 'idempotency');
  await type(page, 'name', 'Build');
  await press(page, 'Tab', 'Tab', 9);
  assert.equal(await page.evaluate('document.activeElement.dataset.f'), 'start', 'focus survives a rename');
});

test('#173: a click that commits a field still reaches its button', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: [] }));
  const { page } = ui;
  await ui.select('Work');
  await type(page, 'action.outputs', 'out.md');
  const at = await page.evaluate(`{ const b = ${field('start')}; b.scrollIntoView(); const r = b.getBoundingClientRect(); ({ x: r.x + 5, y: r.y + 5 }) }`);
  await page.evaluate("window.__clicks = 0; document.getElementById('wfeInspector').addEventListener('click', () => window.__clicks++)");
  for (const type of ['mousePressed', 'mouseReleased']) await page.cdp('Input.dispatchMouseEvent', { type, ...at, button: 'left', clickCount: 1 });
  assert.equal(await page.evaluate('window.__clicks'), 1);
  assert.equal((await ui.saved()).states.Work.action.outputs[0], 'out.md');
});

test('#173: selecting another state keeps what was still being typed', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: [] }));
  await ui.select('Work');
  await type(ui.page, 'action.outputs', 'out.md');
  const at = await ui.page.evaluate(`{ const r = document.querySelector('.wfe-node[data-name="Done"]').getBoundingClientRect(); ({ x: r.x + 20, y: r.y + 10 }) }`);
  for (const phase of ['mousePressed', 'mouseReleased']) await ui.page.cdp('Input.dispatchMouseEvent', { type: phase, ...at, button: 'left', clickCount: 1 });
  assert.deepEqual((await ui.saved()).states.Work.action.outputs, ['out.md']);
});

test('#489 switching a command step with network disabled to omp_yolo drops network', async t => {
  const ui = await open(t, oneTask({ kind: 'command', argv: ['true'], network: 'disabled' }));
  await ui.select('Work');
  assert.equal(await ui.value('action.network'), 'disabled');
  await ui.set('action.kind', 'omp_yolo');
  assert.equal(await ui.page.evaluate(`${field('action.network')}`), null);
  const saved = await ui.saved();
  assert.equal(saved.states.Work.action.kind, 'omp_yolo');
  assert.equal('network' in saved.states.Work.action, false);
});
