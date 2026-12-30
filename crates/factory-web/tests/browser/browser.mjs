// Minimal Chrome DevTools Protocol driver: headless Chrome plus Node's built-in
// WebSocket, so the browser tests need no npm packages.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

function chromeBinary() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  for (const name of ['google-chrome', 'chromium', 'chromium-browser']) {
    for (const dir of (process.env.PATH ?? '').split(delimiter)) {
      if (existsSync(join(dir, name))) return join(dir, name);
    }
  }
  throw new Error('No Chrome/Chromium on PATH; set CHROME_BIN');
}

function devtoolsUrl(chrome) {
  return new Promise((resolve, reject) => {
    let stderr = '';
    chrome.stderr.setEncoding('utf8');
    chrome.stderr.on('data', chunk => {
      stderr += chunk;
      const match = stderr.match(/DevTools listening on (ws:\S+)/);
      if (match) resolve(match[1]);
    });
    chrome.once('error', reject);
    chrome.once('exit', code => reject(new Error(`Chrome exited (${code}): ${stderr}`)));
  });
}

export async function launchBrowser() {
  const profile = await mkdtemp(join(tmpdir(), 'factory-browser-'));
  // --no-sandbox: the only pages loaded are this suite's own local fixtures,
  // and unprivileged CI/dev hosts often cannot set up Chrome's sandbox.
  const chrome = spawn(chromeBinary(), [
    '--headless=new', '--no-sandbox', '--no-first-run', '--disable-gpu',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  ], { stdio: ['ignore', 'ignore', 'pipe'] });

  const socket = new WebSocket(await devtoolsUrl(chrome));
  await once(socket, 'open');
  const pending = new Map();
  let nextId = 0;
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data);
    const waiter = pending.get(message.id);
    if (!waiter) return;
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error(message.error.message));
    else waiter.resolve(message.result);
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++nextId;
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params, sessionId }));
  });

  async function newPage(url) {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const evaluate = async expression => {
      const { result, exceptionDetails } = await send(
        'Runtime.evaluate', { expression, returnByValue: true }, sessionId);
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description);
      return result.value;
    };
    // Polls until `expression` is truthy. Evaluation errors are retried because
    // a navigation in progress destroys the execution context.
    const waitFor = async (expression, timeoutMs = 5000) => {
      const deadline = Date.now() + timeoutMs;
      let lastError;
      while (Date.now() < deadline) {
        try {
          if (await evaluate(expression)) return;
        } catch (error) {
          lastError = error;
        }
        await sleep(20);
      }
      throw new Error(`Timed out waiting for: ${expression}`, { cause: lastError });
    };
    await send('Page.navigate', { url }, sessionId);
    await waitFor("document.readyState === 'complete'");
    // Raw DevTools commands, for real keyboard and mouse input.
    const cdp = (method, params) => send(method, params, sessionId);
    const activate = () => send('Target.activateTarget', { targetId });
    return { evaluate, waitFor, cdp, activate, close: () => send('Target.closeTarget', { targetId }) };
  }

  async function close() {
    const exited = once(chrome, 'exit');
    await send('Browser.close');
    await exited;
    socket.close();
    await rm(profile, { recursive: true, force: true, maxRetries: 5 });
  }

  return { newPage, close };
}
