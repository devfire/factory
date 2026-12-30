// Drafts, dirty state, saving and discarding in the workflow editor.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { launchBrowser } from './browser.mjs';
import { startEditorServer, succeedDef } from './editor-fixture.mjs';

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

const edit = (overrides = {}) => ({ mode: 'edit', workflowId: 'wf1', editingRevision: 2, latestRevision: 2, latestSha256: 'b', ...overrides });
const byId = id => `document.getElementById('${id}')`;
const click = (page, id) => page.evaluate(`${byId(id)}.click()`);
const type = (page, id, value, event = 'change') =>
  page.evaluate(`(e => { e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('${event}')); })(${byId(id)})`);
const value = (page, id) => page.evaluate(`${byId(id)}.value`);
const badge = page => page.evaluate(`${byId('wfStatusBadge')}.textContent`);
const saveDisabled = page => page.evaluate(`${byId('btnSave')}.disabled`);
const nodeCount = page => page.evaluate("document.querySelectorAll('.wfe-node').length");
const banners = page => page.evaluate(`${byId('wfeBanners')}.textContent`);
const draftKeys = page => page.evaluate('Object.keys(sessionStorage)');
// True when leaving the page now would raise the "unsaved changes" prompt.
const wouldPrompt = page => page.evaluate("!window.dispatchEvent(new Event('beforeunload', { cancelable: true }))");

async function open(t, initial) {
  const server = await startEditorServer(initial);
  t.after(() => server.close());
  const page = await browser.newPage(server.url);
  t.after(() => page.close());
  await page.waitFor("document.querySelector('.wfe-node')");
  // Reloads the same tab (keeping sessionStorage) with different server data.
  const reopen = async changes => {
    Object.assign(server.state.initial, changes);
    await page.evaluate('window.onbeforeunload = null; window.stale = true');
    await page.evaluate('location.reload()').catch(() => {});
    await page.waitFor("!window.stale && document.querySelector('.wfe-node')");
  };
  return { server, page, reopen };
}

test('#174 a draft of the latest revision does not leak into an older revision', async t => {
  const { page, reopen } = await open(t, edit());
  await click(page, 'btnAdd');
  await reopen({ editingRevision: 1 });
  assert.equal(await nodeCount(page), 1);
  await reopen({ editingRevision: 2 });
  assert.equal(await nodeCount(page), 2);
});

test('#174 a restored draft is announced, a fresh page is not', async t => {
  const { page, reopen } = await open(t);
  assert.doesNotMatch(await banners(page), /Restored/);
  await click(page, 'btnAdd');
  await reopen({});
  assert.match(await banners(page), /Restored an unsaved draft/);
});

test('#330 a draft is not offered to a different user or tenant', async t => {
  const { page, reopen } = await open(t, edit({ draftScope: 'user-a:tenant-a' }));
  await click(page, 'btnAdd');
  await reopen({ draftScope: 'user-b:tenant-b' });
  assert.doesNotMatch(await banners(page), /Restored/);
  assert.equal(await nodeCount(page), 1);
});

test('#174 the conflict warning survives further edits to a stale draft', async t => {
  const { page, reopen } = await open(t, edit());
  await click(page, 'btnAdd');
  await reopen({ editingRevision: 3, latestRevision: 3, latestSha256: 'c' });
  assert.match(await banners(page), /Conflict.*r3.*r2/);
  await click(page, 'btnAdd');
  await reopen({});
  assert.match(await banners(page), /Conflict.*r3.*r2/);
});

test('#174 discarding a draft does not raise the leave-page prompt', async t => {
  const { page } = await open(t);
  await click(page, 'btnAdd');
  // Record whether the reload that Discard triggers was blocked.
  await page.evaluate("window.addEventListener('beforeunload', e => sessionStorage.setItem('prompted', String(e.defaultPrevented))); window.stale = true");
  // Registered last, so this sees the editor's verdict; then let the reload go ahead.
  await page.evaluate("window.addEventListener('beforeunload', e => { Object.defineProperty(e, 'returnValue', { value: '' }); })");
  await click(page, 'btnDiscard').catch(() => {});
  await page.waitFor("!window.stale && document.querySelector('.wfe-node')");
  assert.equal(await page.evaluate("sessionStorage.getItem('prompted')"), 'false');
  assert.equal(await nodeCount(page), 1);
});

test('#175 an unchanged workflow cannot be saved', async t => {
  const { server, page } = await open(t, edit());
  assert.equal(await badge(page), 'Saved');
  assert.equal(await saveDisabled(page), true);
  await click(page, 'btnSave');
  await sleep(100);
  assert.equal(server.state.requests.length, 0);
});

test('#330 a stored layout lacking a state opens as saved, not unsaved', async t => {
  const def = { version: '1', name: 'demo', start_at: 'Start', states: { Start: { type: 'pass', next: 'Done' }, Done: { type: 'succeed' } } };
  const { page } = await open(t, edit({ def, layout: { nodes: { Start: { x: 100, y: 100 } }, viewport: { x: 40, y: 40, zoom: 1 } } }));
  assert.equal(await badge(page), 'Saved');
  assert.equal(await saveDisabled(page), true);
  assert.equal(await wouldPrompt(page), false);
});

test('#175 an older revision can be republished unchanged', async t => {
  const { page } = await open(t, edit({ editingRevision: 1 }));
  assert.equal(await saveDisabled(page), false);
});

test('#175 a never-saved workflow is badged Unsaved without prompting on leave', async t => {
  const { page } = await open(t);
  assert.equal(await badge(page), 'Unsaved');
  assert.equal(await saveDisabled(page), false);
  assert.equal(await wouldPrompt(page), false);
});

test('#175 undo and redo restore the Name field and the clean state', async t => {
  const { page } = await open(t);
  await type(page, 'wfName', 'renamed');
  assert.equal(await wouldPrompt(page), true);
  await click(page, 'btnUndo');
  assert.equal(await value(page, 'wfName'), 'demo');
  assert.equal(await wouldPrompt(page), false);
  assert.deepEqual(await draftKeys(page), []);
  await click(page, 'btnRedo');
  assert.equal(await value(page, 'wfName'), 'renamed');
  assert.equal(await wouldPrompt(page), true);
});

test('#175 undoing every edit returns a saved workflow to Saved', async t => {
  const { page } = await open(t, edit());
  await click(page, 'btnAdd');
  await click(page, 'btnLayout');
  assert.equal(await badge(page), 'Unsaved');
  assert.equal(await saveDisabled(page), false);
  await click(page, 'btnUndo');
  await click(page, 'btnUndo');
  assert.equal(await badge(page), 'Saved');
  assert.equal(await saveDisabled(page), true);
});

test('#175 retyping the saved YAML or layout is not a change', async t => {
  const def = succeedDef();
  const yaml = JSON.stringify(def);
  const { page } = await open(t, edit({ def, yaml }));
  await type(page, 'wfeYaml', `${yaml} `, 'input');
  assert.equal(await badge(page), 'Unsaved');
  await type(page, 'wfeYaml', yaml, 'input');
  assert.equal(await badge(page), 'Saved');
  assert.deepEqual(await draftKeys(page), []);
});

test('#205 a save that cannot reach the server says so and can be retried', async t => {
  const { server, page } = await open(t, edit());
  await click(page, 'btnAdd');
  server.state.offline = true;
  await click(page, 'btnSave');
  await page.waitFor(`${byId('wfeBanners')}.textContent.includes('Could not reach the server')`);
  assert.equal(await saveDisabled(page), false);
  server.state.offline = false;
  await click(page, 'btnSave');
  await page.waitFor("!document.getElementById('btnSave')");
  assert.equal(server.state.requests.at(-1).path, '/ui/workflows/wf1/revisions');
});

test('#175 saving a change leaves the page without a prompt', async t => {
  const { server, page } = await open(t, edit());
  await click(page, 'btnAdd');
  await click(page, 'btnSave');
  await page.waitFor("!document.getElementById('btnSave')");
  assert.equal(server.state.requests.at(-1).path, '/ui/workflows/wf1/revisions');
  assert.equal(await page.evaluate('sessionStorage.length'), 0);
});

test('#330 §5 the editor is inert while a save is in flight', async t => {
  const { server, page } = await open(t, edit());
  await click(page, 'btnAdd');
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  server.state.save = async () => { await gate; return { status: 200, body: { workflow: { id: 'saved' } } }; };
  await click(page, 'btnSave');
  await page.waitFor("document.getElementById('wfeCanvas').inert");
  assert.equal(await page.evaluate("document.getElementById('btnSave').disabled"), true);
  release();
  await page.waitFor("!document.getElementById('btnSave')");
});

const clickBannerRetry = page =>
  page.evaluate("[...document.querySelectorAll('#wfeBanners button')].find(b => b.textContent === 'Retry')?.click()");
const saveCount = server => server.state.requests.filter(r => r.path === '/ui/workflows/wf1/revisions').length;

test('#396 re-signing into another tenant does not resume the save', async t => {
  const { server, page } = await open(t, edit({ draftScope: 'user-a:tenant-acme', tenantSlug: 'acme' }));
  await click(page, 'btnAdd');
  server.state.save = () => ({ status: 401, body: {} });
  await click(page, 'btnSave');
  await page.waitFor(`${byId('wfeBanners')}.textContent.includes('Session expired')`);
  assert.equal(saveCount(server), 1);
  // The new session is in the personal tenant.
  server.state.csrf = {
    csrf_token: 't2',
    draft_scope: 'user-a:tenant-personal',
    tenant_slug: 'personal',
    user_id: 'user-a',
    tenant_id: 'tenant-personal',
  };
  await clickBannerRetry(page);
  await page.waitFor(`${byId('wfeBanners')}.textContent.includes('Switch back to acme')`);
  await sleep(100);
  assert.equal(saveCount(server), 1);
  assert.match(await banners(page), /tenant personal/);
  assert.match(await banners(page), /tenant acme/);
  assert.notEqual(await draftKeys(page), []);
  assert.notEqual(await page.evaluate("document.getElementById('btnSave')"), null);
});

test('#396 re-signing into the same tenant resumes the save', async t => {
  const { server, page } = await open(t, edit({ draftScope: 'user-a:tenant-acme', tenantSlug: 'acme' }));
  await click(page, 'btnAdd');
  let calls = 0;
  server.state.save = () => ({ status: ++calls === 1 ? 401 : 200, body: { workflow: { id: 'saved' } } });
  await click(page, 'btnSave');
  await page.waitFor(`${byId('wfeBanners')}.textContent.includes('Session expired')`);
  assert.equal(saveCount(server), 1);
  // state.csrf is null, so /ui/csrf answers with the matching scope.
  await clickBannerRetry(page);
  await page.waitFor("!document.getElementById('btnSave')");
  assert.equal(saveCount(server), 2);
});

test('#488 typing YAML during a save does not make the next save conflict', async t => {
  const { server, page } = await open(t, edit());
  await click(page, 'btnAdd');
  let release, started;
  const gate = new Promise(resolve => { release = resolve; });
  const saveStarted = new Promise(resolve => { started = resolve; });
  server.state.save = async () => { started(); await gate; return { status: 200, body: { workflow: { id: 'wf1' }, revision: { workflow_id: 'wf1', revision: 3, workflow_sha256: 'c' } } }; };
  await click(page, 'btnSave');
  await saveStarted;
  assert.equal(await page.evaluate("document.getElementById('wfeYaml').readOnly"), true);
  // Synthetic input while the gate is closed: the editor still records it,
  // so the first save must adopt the new revision for the next one.
  await type(page, 'wfeYaml', `${await value(page, 'wfeYaml')} `, 'input');
  release();
  await page.waitFor(`${byId('wfeBanners')}.textContent.includes('Saved, but newer edits are still unsaved')`);
  assert.equal(server.state.requests.filter(r => r.path === '/ui/workflows/wf1/revisions').at(-1).body.expected_revision, 2);
  await click(page, 'btnSave');
  await page.waitFor("!document.getElementById('btnSave')");
  const saves = server.state.requests.filter(r => r.path === '/ui/workflows/wf1/revisions');
  assert.equal(saves.length, 2);
  assert.equal(saves.at(-1).body.expected_revision, 3);
});

test('#488 a new workflow saved during edits saves its next revision, not a second create', async t => {
  const { server, page } = await open(t);
  await click(page, 'btnAdd');
  let release, started;
  const gate = new Promise(resolve => { release = resolve; });
  const saveStarted = new Promise(resolve => { started = resolve; });
  server.state.save = async () => { started(); await gate; return { status: 200, body: { workflow: { id: 'wf-new', latest_revision: 1 }, revision: { workflow_id: 'wf-new', revision: 1, workflow_sha256: 'a' } } }; };
  await click(page, 'btnSave');
  await saveStarted;
  await type(page, 'wfeYaml', `${await value(page, 'wfeYaml')} `, 'input');
  release();
  await page.waitFor(`${byId('wfeBanners')}.textContent.includes('Saved, but newer edits are still unsaved')`);
  assert.equal(server.state.requests.filter(r => r.path === '/ui/workflows').length, 1);
  await click(page, 'btnSave');
  await page.waitFor("!document.getElementById('btnSave')");
  const revisions = server.state.requests.filter(r => r.path === '/ui/workflows/wf-new/revisions');
  assert.equal(revisions.length, 1);
  assert.equal(revisions.at(-1).body.expected_revision, 1);
});
