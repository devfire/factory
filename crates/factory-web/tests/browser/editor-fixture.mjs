// Stand-in for factory-web's workflow editor: the real template, stylesheet and
// script under the production CSP, with the JSON endpoints stubbed.
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';

const TEMPLATES = new URL('../../templates/', import.meta.url);
// Must match the concatenation order in src/lib.rs.
const PARTS = ['core', 'persist', 'edges', 'navigation', 'canvas', 'inspector', 'inspector-task', 'inspector-flow', 'source', 'boot'];
const read = name => readFile(new URL(name, TEMPLATES), 'utf8');
const CSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'";

export async function editorScript() {
  const parts = await Promise.all(PARTS.map(part => read(`workflow-editor/${part}.js`)));
  return `(() => {\n'use strict';\n${parts.join('')}})();\n`;
}

// JSON is valid YAML, so the stub "parses YAML" with JSON.parse. Tests that need
// other behaviour replace `state.validate`.
const defaultValidate = body => {
  try {
    const def = body.def ?? JSON.parse(body.yaml);
    return { valid: true, def, yaml: body.yaml ?? JSON.stringify(def, null, 2) };
  } catch (error) {
    return { valid: false, error: error.message };
  }
};

export const succeedDef = () => ({ version: '1', name: 'demo', start_at: 'Done', states: { Done: { type: 'succeed' } } });

// `initial` overrides fields of the editor's #workflow-initial-data payload.
export async function startEditorServer(initial = {}) {
  const def = initial.def ?? succeedDef();
  const state = {
    initial: { mode: 'new', csrfToken: 't', name: def.name, def, yaml: JSON.stringify(def, null, 2), ...initial },
    validate: defaultValidate,
    save: () => ({ status: 200, body: { workflow: { id: 'saved' } } }),
    // null = GET /ui/csrf answers with the editor's own scope; otherwise
    // the exact body it answers with (#396 re-sign-in into another tenant).
    csrf: null,
    requests: [], // { path, body } of every POST
    offline: false, // drop every connection without answering
  };
  const script = await editorScript();
  const css = await read('workflow-editor.css');
  const template = await read('workflow_editor.html');
  const page = () => {
    const data = JSON.stringify(state.initial).replaceAll('<', '\\u003c');
    const main = template.split('{% block main %}')[1].split('{% endblock %}')[0]
      .replaceAll('{{ title }}', 'Editor').replaceAll('{{ back_href }}', '/ui/workflows')
      .replace('{{ initial_json.as_str()|safe }}', () => data);
    return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><style>${css}</style>
<script defer src="/ui/workflow-editor.js"></script></head><body><main>${main}</main></body></html>`;
  };
  const server = createServer(async (request, response) => {
    if (state.offline) return request.socket.destroy();
    const { pathname } = new URL(request.url, 'http://fixture');
    const reply = (status, type, body) => {
      response.writeHead(status, { 'content-type': type, 'content-security-policy': CSP });
      response.end(body);
    };
    if (request.method === 'POST') {
      let text = '';
      for await (const chunk of request) text += chunk;
      const body = JSON.parse(text);
      state.requests.push({ path: pathname, body });
      if (pathname === '/ui/workflows/validate') {
        // A refused draft is a problem document, as the server answers it.
        const { valid, error, ...parts } = state.validate(body);
        return valid ? reply(200, 'application/json', JSON.stringify({ valid, ...parts }))
          : reply(422, 'application/problem+json', JSON.stringify({ status: 422, detail: error, ...parts }));
      }
      const saved = await state.save(body);
      return reply(saved.status, 'application/json', JSON.stringify(saved.body));
    }
    if (pathname === '/ui/csrf') {
      const body = state.csrf ?? (() => {
        const scope = state.initial.draftScope;
        const [user_id, tenant_id] = scope ? String(scope).split(':') : [null, null];
        return { csrf_token: 't2', draft_scope: scope, tenant_slug: state.initial.tenantSlug ?? null, user_id, tenant_id };
      })();
      return reply(200, 'application/json', JSON.stringify(body));
    }
    if (pathname === '/ui/workflow-editor.js') return reply(200, 'text/javascript', script);
    if (pathname === '/edit') return reply(200, 'text/html', page());
    return reply(200, 'text/html', '<!DOCTYPE html><p id="elsewhere">left the editor</p>');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    state,
    url: `http://127.0.0.1:${server.address().port}/edit`,
    async close() {
      server.closeAllConnections();
      server.close();
      await once(server, 'close');
    },
  };
}
