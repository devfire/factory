// Smoke test of the workflow editor in a real browser.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { launchBrowser } from './browser.mjs';
import { startEditorServer } from './editor-fixture.mjs';

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => { await browser?.close(); });

test('the editor renders a card per state and adds new ones', async t => {
  const server = await startEditorServer();
  t.after(() => server.close());
  const page = await browser.newPage(server.url);
  t.after(() => page.close());
  await page.waitFor("document.querySelector('.wfe-node')");
  await page.evaluate("document.getElementById('btnAdd').click()");
  assert.equal(await page.evaluate("document.querySelectorAll('.wfe-node').length"), 2);
});
