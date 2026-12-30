// Stand-in for factory-web: serves the real templates/dashboard.js under the
// production CSP, with page markup mirroring the real templates and SSE
// streams and failures that each test drives. The run page mirrors run.html:
// the approval form posts to /ui/runs/{id}/decision with a hidden csrf_token,
// a hidden approval_id, a comment input and both decision buttons, and steps
// are one .step-panel per step, each holding .step-visit articles whose
// details carry data-key="<task>:<section>". The live-region page mirrors
// schedules.html: .live-region[data-live] holds the table plus an edit form
// with a text input and a named select, so the swap can actually touch them.
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';

const DASHBOARD_JS = new URL('../../templates/dashboard.js', import.meta.url);
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'";

const titleCase = word => word.charAt(0).toUpperCase() + word.slice(1);
const pill = status =>
  `<span class="status-pill status-${status}"><span class="status-dot"></span>${titleCase(status)}</span>`;

export const run = (id, status) => ({
  id,
  display_id: id.slice(0, 8),
  status_class: status,
  status_label: titleCase(status),
  workflow_name: `workflow ${id.slice(0, 8)}`,
  workflow_href: `/ui/workflows/${id}`,
  cost_usd: '0.00',
  created: 'today',
});

const liveIndicator =
  '<span class="live-indicator is-down" id="liveStatus" role="status"><span class="status-dot"></span><span id="liveLabel">Live updates off</span></span>';

const pipeline = item =>
  `<div data-line="${item.id}"><div class="pipeline-header">${pill(item.status_class)}</div>
<div data-fsm-fit data-fsm-key="fixture"><div class="fsm-viewport" data-width="400" data-height="300"><a class="fsm-node" data-node="Plan" data-x="10" data-y="10" data-w="80" data-h="40" style="left:10px;top:10px;width:80px;height:40px;" href="/ui/runs/${item.id}#stage-Plan">Plan</a></div></div>
<div data-wheel data-stage="Plan"><div class="wheel-row is-latest">Started</div></div></div>`;

const layout = main => `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<link rel="stylesheet" href="/ui/fixture.css"><script defer src="/ui/dashboard.js"></script></head><body><main>${main}</main>
<dialog id="artifactDialog"><h2 id="artifactTitle">Artifact</h2><div id="artifactBody"></div></dialog>
</body></html>`;

const indexPage = runs => layout(`${liveIndicator}
<div id="workflow">${runs[0] ? pipeline(runs[0]) : ''}</div>
<p id="pipelineStatus" role="status"></p>
<input type="search" id="searchInput">
<table><tbody id="runsTableBody">${runs.map((item, index) => `
  <tr data-run-id="${item.id}" data-status="${item.status_class}"${index ? '' : ' class="is-selected"'}>
    <td><a class="run-id-link" href="/ui/runs/${item.id}" data-inspect>${item.display_id}</a></td>
    <td class="workflow-cell"><a href="${item.workflow_href}" data-workflow-link>${item.workflow_name}</a></td>
    <td>${pill(item.status_class)}</td>
    <td class="cost-cell">$${item.cost_usd}</td>
    <td class="created-cell">${item.created}</td>
  </tr>`).join('')}
  <tr id="emptyRow" hidden><td colspan="5">No workflow runs match your filter.</td></tr>
</tbody></table>
<dialog class="detail-screen"></dialog>`);

const runPage = (item, state = {}) => layout(`<div id="workflow">${pipeline(item)}</div>
<section id="details" data-run-id="${item.id}">
  <div class="detail-header">${liveIndicator}</div>
  <nav class="detail-tabs"><a class="detail-tab" href="#plan">Plan</a><a class="detail-tab" href="#output">Live output</a><a class="detail-tab" href="#trace">Trace</a></nav>
  <div class="detail-body"><section id="plan">Plan<details class="step-section"><summary>Output</summary><p>preview</p></details></section><section id="approval"><form method="post" action="/ui/runs/${item.id}/decision"><input type="hidden" name="csrf_token" value="t"><input type="hidden" name="approval_id" value="${state.approvalId}"><input name="comment" aria-label="Comment"><button type="submit" name="decision" value="approve">Approve</button>${state.hideReject ? '' : '<button type="submit" name="decision" value="reject">Reject</button>'}</form></section><section id="output">
    <p data-output-error hidden>Live output is unavailable. <button type="button" data-output-retry>Retry</button></p>
    <pre data-run-output></pre>
  </section><section id="trace"><p data-trace-totals><span>Cost $<span data-trace-cost>0.0000</span></span><span>Unattributed $<span data-trace-unattributed>0.0000</span></span><span><span data-trace-llm-calls>0</span> model calls</span><span><span data-trace-input-tokens>0</span> tokens in</span><span><span data-trace-output-tokens>0</span> out</span><span><span data-trace-cache-tokens>0</span> cache read</span></p><ol data-trace>
    <li data-span-id="run" data-depth="0" data-start="1000" data-end="3000"><span class="trace-label">run</span><span class="trace-bar"></span></li>
    <li data-span-id="attempt" data-depth="1" data-start="1000" data-end="3000"><span class="trace-label">attempt</span><span class="trace-bar"></span></li>
  </ol></section><section id="step"><div class="step-panel" data-step="Implement">
  <article class="step-visit" data-task="task-1"><details class="step-section" open data-key="task-1:events"><summary>Events</summary><p>e1</p></details><details class="step-section" data-key="task-1:output"><summary>Output</summary><p>o1</p></details></article>
  <article class="step-visit" data-task="task-2"><details class="step-section" data-key="task-2:events"><summary>Events</summary><p>e2</p></details><details class="step-section" data-key="task-2:output"><summary>Output</summary><p>o2</p></details></article>
  </div><div class="step-panel" data-step="Review">
  <article class="step-visit" data-task="task-3"><details class="step-section" open data-key="task-3:events"><summary>Events</summary><p>e3</p></details><details class="step-section" data-key="task-3:output"><summary>Output</summary><p>o3</p></details></article>
  </div></section></div>
</section>`);

const repositoriesPage = layout(`<form method="post" action="/ui/repositories">
<input type="search" id="repoSearch">
<table><tbody>
  ${['acme/factory', 'acme/docs'].map(label => `<tr data-repo="${label}">
    <td><input type="checkbox" name="names" value="${label}"></td><td>${label}</td></tr>`).join('')}
  <tr id="repoNoMatch" hidden><td colspan="2">No repositories match your search.</td></tr>
</tbody></table><button type="submit">Register checked</button></form>
<form id="disconnect" method="post" action="/ui/disconnect" data-confirm="Disconnect acme?">
<button type="submit">Disconnect</button></form>`);

const liveRegionPage = status => layout(`${liveIndicator}
<div class="live-region" data-live="/ui/live/events"><table><tbody>
  <tr><td id="status">${status}</td></tr>
  <tr><td><details><summary>Details</summary><pre>more</pre></details></td></tr>
</tbody></table><form action="/ui/live/action"><input id="name" name="name" aria-label="Name"><select name="priority" aria-label="Priority"><option value="low">Low</option><option value="normal" selected>Normal</option><option value="high">High</option></select><button type="submit">Disable</button></form></div>`);

export async function startFixtureServer(runs) {
  const script = await readFile(DASHBOARD_JS);
  const streams = new Map(); // SSE path -> set of open responses
  const requests = []; // every request URL, so tests can see stream cursors
  const state = { runs, sessionExpired: false, failRunFetches: 0, refuseOutput: false, status: 'queued', hideReject: false, approvalId: 'approval-1' };

  const server = createServer((request, response) => {
    requests.push(request.url);
    const { pathname } = new URL(request.url, 'http://fixture');
    const reply = (status, type, body) => {
      response.writeHead(status, { 'content-type': type, 'content-security-policy': CSP });
      response.end(body);
    };
    if (pathname === '/ui/dashboard.js') return reply(200, 'text/javascript', script);
    if (pathname === '/ui/fixture.css') {
      return reply(200, 'text/css', '[data-run-output] { height: 40px; overflow: auto; }');
    }
    if (state.sessionExpired) {
      return reply(401, 'text/html', '<!DOCTYPE html><div class="login-card">Sign in</div>');
    }
    if (pathname.endsWith('/output') && state.refuseOutput) {
      return reply(503, 'text/plain', 'Too many open streams');
    }
    if (pathname.endsWith('/events') || pathname.endsWith('/output') || pathname.endsWith('/spans')) {
      response.writeHead(200, { 'content-type': 'text/event-stream' });
      response.write('retry: 50\n\n');
      const open = streams.get(pathname) ?? new Set();
      streams.set(pathname, open.add(response));
      response.on('close', () => open.delete(response));
      return undefined;
    }
    if (pathname === '/ui/repositories') return reply(200, 'text/html', repositoriesPage);
    if (pathname === '/ui/live') return reply(200, 'text/html', liveRegionPage(state.status));
    if (pathname === '/ui') return reply(200, 'text/html', indexPage(state.runs));
    const item = state.runs.find(candidate => pathname === `/ui/runs/${candidate.id}`);
    if (!item) return reply(404, 'text/plain', 'Not found');
    if (state.failRunFetches > 0) {
      state.failRunFetches -= 1;
      return reply(503, 'text/plain', 'Unavailable');
    }
    return reply(200, 'text/html', runPage(item, state));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  return {
    state,
    requests,
    url: `http://127.0.0.1:${server.address().port}`,
    subscribers: path => streams.get(path)?.size ?? 0,
    send(path, event, data) {
      for (const response of streams.get(path) ?? []) {
        response.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      }
    },
    // What an expiring session looks like to the client: the server ends the
    // open streams and answers every later request 401.
    expireSession() {
      state.sessionExpired = true;
      for (const open of streams.values()) for (const response of open) response.end();
    },
    async close() {
      server.closeAllConnections();
      server.close();
      await once(server, 'close');
    },
  };
}
