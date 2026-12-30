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

test('#481 a live update keeps a closed section closed and opens only its own visit', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#approval`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  const section = (visit, key) =>
    `document.querySelector('.step-visit[data-task="${visit}"] [data-key="${key}"]')`;
  await page.evaluate(`{
    ${section('task-1', 'task-1:events')}.open = false;
    ${section('task-2', 'task-2:output')}.open = true;
  }`);

  server.state.runs = [run(FIRST, 'completed')];
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-pill.status-completed')");

  assert.equal(await page.evaluate(`${section('task-1', 'task-1:events')}.open`), false);
  assert.equal(await page.evaluate(`${section('task-2', 'task-2:output')}.open`), true);
  assert.equal(await page.evaluate(`${section('task-2', 'task-2:events')}.open`), false);
  assert.equal(await page.evaluate(`${section('task-1', 'task-1:output')}.open`), false);
});

test('#482 the open inspector keeps its stream when its run leaves the list', async t => {
  const { server, page } = await open(t, '/ui', [run(FIRST, 'running'), run(SECOND, 'running')]);
  await subscribed(server, '/ui/events');
  await page.evaluate(`document.querySelector('tr[data-run-id="${FIRST}"] [data-inspect]').click()`);
  await page.waitFor("document.querySelector('dialog.detail-screen[open]')");
  await subscribed(server, `/ui/runs/${FIRST}/events`);

  server.send('/ui/events', 'runs', {
    total: 1, success_rate: '100%', total_cost: '0.00', running: 1, runs: [run(SECOND, 'running')],
  });
  await page.waitFor("[...document.querySelectorAll('tr[data-run-id]')].length === 1");

  assert.equal(server.subscribers(`/ui/runs/${FIRST}/events`), 1);
  assert.equal(server.subscribers(`/ui/runs/${SECOND}/events`), 0);
});

test('#483 focus on a plain form button survives a live-region swap', async t => {
  const { server, page } = await open(t, '/ui/live', []);
  await subscribed(server, '/ui/live/events');
  const button = "document.querySelector('.live-region form button')";
  await page.evaluate(`${button}.focus()`);
  assert.equal(await page.evaluate(`document.activeElement === ${button}`), true);

  server.state.status = 'sent';
  server.send('/ui/live/events', 'change', {});
  await page.waitFor("document.getElementById('status').textContent === 'sent'");

  assert.equal(await page.evaluate(`document.activeElement === ${button}`), true);
  assert.equal(await page.evaluate("document.activeElement.textContent"), 'Disable');
});

test('#484 a node dropped after a mid-drag live update shows the dropped position', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await page.evaluate(`{
    const fire = type => document.querySelector('#workflow .fsm-node')
      .dispatchEvent(new PointerEvent(type, { bubbles: true, clientX: 20, clientY: 20, pointerType: 'mouse', button: 0, pointerId: 1 }));
    fire('pointerdown');
  }`);

  server.state.runs = [run(FIRST, 'completed')];
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-pill.status-completed')");

  await page.evaluate(`{
    const fire = type => document.querySelector('#workflow .fsm-node')
      .dispatchEvent(new PointerEvent(type, { bubbles: true, clientX: 70, clientY: 20, pointerType: 'mouse', button: 0, pointerId: 1 }));
    fire('pointermove');
    fire('pointerup');
  }`);

  const saved = await page.evaluate("JSON.parse(sessionStorage.getItem('factory:fsm-pos:fixture')).Plan.x");
  assert.equal(await page.evaluate("document.querySelector('#workflow .fsm-node').style.left"), `${saved}px`);
});

test('#485 the pipeline is not a live region; only the chosen status is announced', async t => {
  const { server, page } = await open(t, '/ui', [run(FIRST, 'running')]);
  await subscribed(server, '/ui/events');

  assert.equal(await page.evaluate("document.getElementById('workflow').getAttribute('aria-live')"), null);
  assert.equal(await page.evaluate("document.querySelector('#pipelineStatus[role=\"status\"]')?.tagName"), 'P');

  server.send('/ui/events', 'runs', {
    total: 1, success_rate: '50%', total_cost: '0.00', running: 0, runs: [run(FIRST, 'completed')],
  });
  await page.waitFor("document.getElementById('pipelineStatus').textContent.includes('Completed')");
});

test('#330 a server-rendered live region keeps focus and the chosen select', async t => {
  const { server, page } = await open(t, '/ui/live', []);
  await subscribed(server, '/ui/live/events');
  await page.evaluate(`{
    const input = document.getElementById('name');
    input.value = 'half typed';
    input.focus();
    document.querySelector('.live-region select[name="priority"]').value = 'high';
  }`);

  server.state.status = 'sent';
  server.send('/ui/live/events', 'change', {});

  await page.waitFor("document.getElementById('status').textContent === 'sent'");
  // The input and select live inside [data-live], so the swap replaces them:
  // the chosen select is restored by name and focus returns to the input.
  // (The typed text itself is not preserved — only focus, caret position
  // within the restored value, and selects survive the swap.)
  assert.equal(await page.evaluate("document.querySelector('.live-region select[name=\"priority\"]').value"), 'high');
  assert.equal(await page.evaluate("document.activeElement === document.getElementById('name')"), true);
});

test('#330 an approval comment carries over for the same approval but not a new one', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#approval`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await page.evaluate("document.querySelector('#details input[name=\"comment\"]').value = 'looks good'");

  // Same approval, other content changed (Reject disappears): the swap
  // happens and the comment stays. The run stays non-terminal — a terminal
  // run stops its stream, so no second change could arrive.
  server.state.hideReject = true;
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("!document.querySelector('#details button[name=\"decision\"][value=\"reject\"]')");
  assert.equal(await page.evaluate("document.querySelector('#details input[name=\"comment\"]').value"), 'looks good');

  // A new approval starts empty; the old comment must not carry over.
  server.state.approvalId = 'approval-2';
  server.state.hideReject = false;
  server.send(`/ui/runs/${FIRST}/events`, 'change', {});
  await page.waitFor("document.querySelector('#details input[name=\"comment\"]').value === ''");
});

test('#395 a hidden tab releases its streams and resumes from the last sequence', async t => {
  const { server, page } = await open(t, `/ui/runs/${FIRST}#output`, [run(FIRST, 'running')]);
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await subscribed(server, OUTPUT);

  // Consume batches so the resumed streams continue where they left off.
  server.send(`/ui/runs/${FIRST}/events`, 'change', { seq: 5 });
  server.send(OUTPUT, 'output', { seq: 3, stream: 'stdout', content: 'hi' });
  await page.waitFor(`${panel}.textContent.includes('hi')`);

  // Opening another foreground tab in the same window genuinely hides this tab.
  const cover = await browser.newPage('about:blank');
  t.after(() => cover.close());
  await page.waitFor('document.hidden');
  const deadline = Date.now() + 5000;
  while (server.subscribers(`/ui/runs/${FIRST}/events`) || server.subscribers(OUTPUT)) {
    assert.ok(Date.now() < deadline, 'hidden tab must drop its streams');
    await sleep(20);
  }

  await page.activate();
  await page.waitFor('!document.hidden');
  await subscribed(server, `/ui/runs/${FIRST}/events`);
  await subscribed(server, OUTPUT);
  assert.ok(server.requests.includes(`/ui/runs/${FIRST}/events?after_seq=5`),
    'run events must resume from the last batch, not replay the run');
  assert.ok(server.requests.includes(`${OUTPUT}?after_seq=3`),
    'output must resume from the last chunk');
});
