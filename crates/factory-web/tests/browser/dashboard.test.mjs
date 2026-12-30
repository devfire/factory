// Real-browser tests of the dashboard's live updates.
// Run: node --test 'crates/factory-web/tests/browser/*.test.mjs'
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { launchBrowser } from './browser.mjs';
import { run, startFixtureServer } from './fixture-server.mjs';

const FIRST = '11111111-1111-4111-8111-111111111111';
const SECOND = '22222222-2222-4222-8222-222222222222';
const NEWEST = '33333333-3333-4333-8333-333333333333';

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

async function open(t, path, runs) {
  const server = await startFixtureServer(runs);
  t.after(() => server.close());
  const page = await browser.newPage(`${server.url}${path}`);
  t.after(() => page.close());
  return { server, page };
}

async function subscribed(server, path) {
  const deadline = Date.now() + 5000;
  while (!server.subscribers(path)) {
    assert.ok(Date.now() < deadline, `nothing subscribed to ${path}`);
    await sleep(20);
  }
}

test('an expired session offers sign-in instead of reconnecting forever', async t => {
  const { server, page } = await open(t, '/ui', [run(FIRST, 'running')]);
  await subscribed(server, '/ui/events');
  await page.waitFor("document.getElementById('liveLabel').textContent === 'Live'");

  server.expireSession();

  await page.waitFor("document.querySelector('#liveStatus button')");
  assert.doesNotMatch(
    await page.evaluate("document.getElementById('liveStatus').textContent"), /Reconnecting/);
  await page.evaluate("document.querySelector('#liveStatus button').click()");
  await page.waitFor("document.querySelector('.login-card')");
});

test('a failed final refresh is retried until the finished run is shown', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);

  server.state.runs = [run(FIRST, 'completed')];
  server.state.failRunFetches = 1;
  server.send(`/ui/runs/${FIRST}/events`, 'done', {});

  await page.waitFor("document.querySelector('#workflow .status-pill.status-completed')");
  assert.equal(server.state.failRunFetches, 0, 'the first refresh must have failed');
});

test('#204 a live update adds no resize listener, yet its new wheel still repaints', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}`, [run(FIRST, 'pending')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await page.evaluate(`window.added = 0; {
    const add = window.addEventListener;
    window.addEventListener = function (type, ...rest) {
      if (type === 'resize') window.added += 1;
      return add.call(this, type, ...rest);
    };
  }`);

  server.state.runs = [run(FIRST, 'running')];
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-running')");

  assert.equal(await page.evaluate('window.added'), 0);
  assert.notEqual(await page.evaluate(`(() => {
    const row = document.querySelector('#workflow .wheel-row');
    row.style.transform = '';
    window.dispatchEvent(new Event('resize'));
    return row.style.transform;
  })()`), '');
});

test('keyboard focus stays on a run link across a live list update', async t => {
  const { server, page } = await open(t, '/ui', [run(FIRST, 'running'), run(SECOND, 'running')]);
  await subscribed(server, '/ui/events');
  const link = `document.querySelector('tr[data-run-id="${SECOND}"] [data-workflow-link]')`;
  await page.evaluate(`${link}.focus()`);

  const runs = [run(NEWEST, 'pending'), run(FIRST, 'running'), run(SECOND, 'completed')];
  server.send('/ui/events', 'runs', {
    total: 3, success_rate: '100%', total_cost: '0.00', running: 1, runs,
  });
  await page.waitFor(`document.querySelector('tr[data-run-id="${SECOND}"][data-status="completed"]')`);

  assert.equal(await page.evaluate(`document.activeElement === ${link}`), true);
  assert.deepEqual(
    await page.evaluate("[...document.querySelectorAll('tr[data-run-id]')].map(row => row.dataset.runId)"),
    [NEWEST, FIRST, SECOND]);
});

test('typing narrows the pickable repositories and keeps hidden ones checked', async t => {
  const { page } = await open(t, '/ui/repositories', []);
  const type = query => page.evaluate(`{
    const search = document.getElementById('repoSearch');
    search.value = ${JSON.stringify(query)};
    search.dispatchEvent(new Event('input'));
  }`);
  const shown = () => page.evaluate(
    "[...document.querySelectorAll('tr[data-repo]')].filter(row => !row.hidden).map(row => row.dataset.repo)");

  await page.evaluate("document.querySelector('input[value=\"acme/factory\"]').click()");
  await type(' DOC ');
  assert.deepEqual(await shown(), ['acme/docs']);
  await type('nothing');
  assert.deepEqual(await shown(), []);
  assert.equal(await page.evaluate("document.getElementById('repoNoMatch').hidden"), false);
  await type('');
  assert.deepEqual(await shown(), ['acme/factory', 'acme/docs']);
  assert.equal(await page.evaluate("document.getElementById('repoNoMatch').hidden"), true);
  assert.equal(await page.evaluate("new FormData(document.querySelector('form')).getAll('names').join()"), 'acme/factory');
});

test('a form with a confirmation is sent only when it is accepted', async t => {
  const { page } = await open(t, '/ui/repositories', []);
  const submit = accepted => page.evaluate(`{
    window.confirm = message => { window.asked = message; return ${accepted}; };
    const form = document.getElementById('disconnect');
    let prevented;
    form.addEventListener('submit', event => { prevented = event.defaultPrevented; }, { once: true });
    document.addEventListener('submit', event => { prevented = event.defaultPrevented; event.preventDefault(); }, { once: true });
    form.requestSubmit();
    window.prevented = prevented;
  }`);

  await submit(false);
  assert.equal(await page.evaluate('window.prevented'), true);
  assert.equal(await page.evaluate('window.asked'), 'Disconnect acme?');
  await submit(true);
  assert.equal(await page.evaluate('window.prevented'), false);
});

const OUTPUT = `/ui/runs/${FIRST}/output`;
const panel = "document.querySelector('[data-run-output]')";
const failure = "document.querySelector('[data-output-error]')";

test('live output stays where the reader scrolled to across a page refresh', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#output`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await subscribed(server, OUTPUT);
  const content = Array.from({ length: 50 }, (_, line) => `line ${line}\n`).join('');
  server.send(OUTPUT, 'output', { seq: 1, stream: 'stdout', content });
  await page.waitFor(`${panel}.textContent.includes('line 49')`);
  await page.evaluate(`window.before = ${panel}; new Promise(done => {
    ${panel}.addEventListener('scroll', () => done(), { once: true });
    ${panel}.scrollTop = 30;
  })`);

  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor(`${panel} !== window.before && ${panel}.childElementCount === 1`);

  assert.equal(await page.evaluate(`${panel}.scrollTop`), 30);
});

test('a refused output stream says so and can be retried', async t => {
  const server = await startFixtureServer([run(FIRST, 'running')]);
  t.after(() => server.close());
  server.state.refuseOutput = true;
  const page = await browser.newPage(`${server.url}/ui/runs/${FIRST}#output`);
  t.after(() => page.close());
  await page.waitFor(`!${failure}.hidden`);

  server.state.refuseOutput = false;
  await page.evaluate("document.querySelector('[data-output-retry]').click()");

  await subscribed(server, OUTPUT);
  await page.waitFor(`${failure}.hidden`);
});

test('#330 §1 a live update keeps focus, caret and open sections', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#approval`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await page.evaluate(`{
    const input = document.querySelector('#details input[name="comment"]');
    input.value = 'looks good';
    input.focus();
    input.setSelectionRange(5, 5);
    document.querySelector('#details details').open = true;
  }`);

  server.state.runs = [run(FIRST, 'completed')];
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-pill.status-completed')");

  assert.equal(await page.evaluate("document.querySelector('#details details').open"), true);
  assert.equal(await page.evaluate("document.activeElement === document.querySelector('#details input[name=\"comment\"]')"), true);
  assert.equal(await page.evaluate('document.activeElement.selectionStart'), 5);
});

test('#375 a live update keeps focus on Reject instead of moving it to Approve', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#approval`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await page.evaluate("document.querySelector('#details button[name=\"decision\"][value=\"reject\"]').focus()");
  assert.equal(await page.evaluate('document.activeElement.value'), 'reject');

  server.state.runs = [run(FIRST, 'completed')];
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-pill.status-completed')");

  assert.equal(await page.evaluate('document.activeElement.tagName'), 'BUTTON');
  assert.equal(await page.evaluate('document.activeElement.value'), 'reject');
});

test('#375 a live update does not move focus to Approve when Reject disappears', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#approval`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await page.evaluate("document.querySelector('#details button[name=\"decision\"][value=\"reject\"]').focus()");

  server.state.hideReject = true;
  server.state.runs = [run(FIRST, 'completed')];
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-pill.status-completed')");

  assert.notEqual(await page.evaluate('document.activeElement?.value'), 'approve');
  assert.notEqual(await page.evaluate('document.activeElement?.type'), 'submit');
});

test('#330 §9 a page opened with no runs loads the first run when it appears', async t => {
  const { server, page } = await open(t, '/ui', []);
  await subscribed(server, '/ui/events');

  server.state.runs = [run(FIRST, 'running')];
  server.send('/ui/events', 'runs', {
    total: 1, success_rate: '100%', total_cost: '0.00', running: 1, runs: [run(FIRST, 'running')],
  });
  await page.waitFor(`document.querySelector('#workflow [data-line="${FIRST}"]')`);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
});

test('#330 a server-rendered live region updates without losing typed input', async t => {
  const { server, page } = await open(t, '/ui/live', []);
  await subscribed(server, '/ui/live/events');
  await page.evaluate("document.getElementById('name').value = 'half typed'");

  server.state.status = 'sent';
  server.send('/ui/live/events', 'change', {});

  await page.waitFor("document.getElementById('status').textContent === 'sent'");
  assert.equal(await page.evaluate("document.getElementById('name').value"), 'half typed');
});
