// Real-browser test of the run page's live Trace tab.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { launchBrowser } from './browser.mjs';
import { run, startFixtureServer } from './fixture-server.mjs';

const ID = '11111111-1111-4111-8111-111111111111';
const PATH = `/ui/runs/${ID}/spans`;

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

const span = (seq, detail) => ({
  seq,
  span_id: `leaf${seq}`,
  parent_span_id: 'attempt',
  started_at: '1970-01-01T00:00:02.000Z',
  duration_ms: 500,
  status: 'ok',
  detail,
});

test('spans are followed while the tab shows, as text, and survive a page swap', async t => {
  const server = await startFixtureServer([run(ID, 'running')]);
  t.after(() => server.close());
  const page = await browser.newPage(`${server.url}/ui/runs/${ID}`);
  t.after(() => page.close());
  assert.equal(server.subscribers(PATH), 0, 'nothing is followed until the tab shows');

  await page.evaluate("location.hash = '#trace'");
  const deadline = Date.now() + 5000;
  while (!server.subscribers(PATH)) {
    assert.ok(Date.now() < deadline, 'nothing subscribed to the spans');
    await sleep(20);
  }
  server.send(PATH, 'span', span(1, { kind: 'tool', name: '<img src=x>' }));
  server.send(PATH, 'span', span(2, { kind: 'git', operation: 'push' }));
  const labels = "[...document.querySelectorAll('[data-trace] .trace-label')].map(n => n.textContent).join('|')";
  await page.waitFor(`(${labels}) === 'run|attempt|tool <img src=x>|git push'`);
  assert.equal(await page.evaluate("document.querySelector('[data-trace] img')"), null);
  assert.equal(
    await page.evaluate("document.querySelector('[data-span-id=leaf1] .trace-bar').style.left"), '50%');

  server.state.runs = [run(ID, 'completed')];
  server.send(`/ui/runs/${ID}/events`, 'change', {});
  await page.waitFor("document.querySelector('#workflow .status-completed')");
  await page.waitFor(`(${labels}) === 'run|attempt|tool <img src=x>|git push'`);
});

test('model call totals update from span events without a run event', async t => {
  // #512: totals must not stay at 0 while llm spans stream in.
  const server = await startFixtureServer([run(ID, 'running')]);
  t.after(() => server.close());
  const page = await browser.newPage(`${server.url}/ui/runs/${ID}`);
  t.after(() => page.close());
  await page.evaluate("location.hash = '#trace'");
  const deadline = Date.now() + 5000;
  while (!server.subscribers(PATH)) {
    assert.ok(Date.now() < deadline, 'nothing subscribed to the spans');
    await sleep(20);
  }
  const calls = "document.querySelector('[data-trace-llm-calls]').textContent";
  assert.equal(await page.evaluate(calls), '0');
  server.send(PATH, 'span', span(1, {
    kind: 'llm', provider: 'anthropic', model: 'claude',
    tokens: { input: 110, output: 5, cache_read: 100, cache_write: 0, reasoning: 0 },
    cost_micros: 1234,
  }));
  await page.waitFor(`(${calls}) === '1'`);
  assert.equal(await page.evaluate("document.querySelector('[data-trace-input-tokens]').textContent"), '110');
  // A totals event then replaces the live figure with the server totals.
  server.send(PATH, 'totals', {
    seq: 1,
    totals: {
      cost_micros: 2000, attributed_micros: 2000, unattributed_micros: 0,
      unrecorded_micros: 0, llm_calls: 1,
      tokens: { input: 110, output: 5, cache_read: 100, cache_write: 0, reasoning: 0 },
    },
  });
  await page.waitFor("document.querySelector('[data-trace-cost]').textContent === '0.0020'");
  assert.equal(await page.evaluate(calls), '1');
});

test('5000 spans are laid out within a time limit', async t => {
  // #515: layout is scheduled once per frame, not once per span.
  const server = await startFixtureServer([run(ID, 'running')]);
  t.after(() => server.close());
  const page = await browser.newPage(`${server.url}/ui/runs/${ID}`);
  t.after(() => page.close());
  await page.evaluate("location.hash = '#trace'");
  const deadline = Date.now() + 5000;
  while (!server.subscribers(PATH)) {
    assert.ok(Date.now() < deadline, 'nothing subscribed to the spans');
    await sleep(20);
  }
  const started = Date.now();
  for (let seq = 1; seq <= 5000; seq++) {
    server.send(PATH, 'span', span(seq, { kind: 'tool', name: 'bash' }));
  }
  await page.waitFor(
    "document.querySelector('[data-span-id=leaf5000] .trace-bar').style.left !== ''",
    15000);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 15000, `layout took ${elapsed} ms`);
});
