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
